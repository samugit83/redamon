/**
 * The project teardown (HD-11): the steps of DELETE /api/projects/[id], in their
 * order, shared with DELETE /api/users/[id] and the admin projects delete. Every
 * external boundary is a double (Prisma, the orchestrator, the agent, Neo4j, the
 * workspace purge, the body GC, the Kali sandbox hooks); the authorization archive
 * and the triage client are real.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'

const h = vi.hoisted(() => ({
  events: [] as string[],
  capturedFindMany: vi.fn(),
  jobsUpdateMany: vi.fn(),
  scanJobs: vi.fn(),
  conversations: vi.fn(),
  authorizationCount: vi.fn(),
  archiveSql: [] as { sql: string; params: unknown[] }[],
  archiveFails: false,
  projectDelete: vi.fn(),
  orchestrator: vi.fn(),
  agent: vi.fn(),
  purge: vi.fn(),
  gc: vi.fn(),
  graphRun: vi.fn(),
  sandboxProjectDeleted: vi.fn(),
  sandboxAccessChanged: vi.fn(),
}))

vi.mock('@/lib/prisma', () => ({
  default: {
    capturedHttpTransaction: { findMany: (...a: unknown[]) => h.capturedFindMany(...a) },
    jobQueue: { updateMany: (...a: unknown[]) => h.jobsUpdateMany(...a) },
    scanJob: { findMany: (...a: unknown[]) => h.scanJobs(...a) },
    conversation: { findMany: (...a: unknown[]) => h.conversations(...a) },
    engagementAuthorization: { count: (...a: unknown[]) => h.authorizationCount(...a) },
    project: { delete: (...a: unknown[]) => h.projectDelete(...a) },
    $transaction: async (fn: (tx: unknown) => unknown) => fn({
      $executeRawUnsafe: async (sql: string, ...params: unknown[]) => {
        if (h.archiveFails && sql.includes('INSERT')) throw new Error('archive table missing')
        h.archiveSql.push({ sql, params })
        if (sql.includes('INSERT')) h.events.push(`archive ${params[0]}`)
        return 1
      },
    }),
  },
}))
const core = vi.hoisted(() => ({ CORE_RECORD: null as object | null, CORE_PLUGIN_SERVER_ENTRIES: [] }))
vi.mock('@/lib/corePlugins/server.generated', () => core)
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: (...a: unknown[]) => h.orchestrator(...a) }))
vi.mock('@/lib/agentFetch', async () => ({
  ...(await vi.importActual<typeof import('@/lib/agentFetch')>('@/lib/agentFetch')),
  agentFetch: (...a: unknown[]) => h.agent(...a),
}))
vi.mock('@/lib/workspacePurge', () => ({ purgeProjectWorkspace: (...a: unknown[]) => h.purge(...a) }))
vi.mock('@/lib/captureBodies', () => ({ gcOrphanBodies: (...a: unknown[]) => h.gc(...a) }))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({ run: (...a: unknown[]) => h.graphRun(...a), close: async () => undefined }),
}))
vi.mock('@/lib/sandbox/lifecycle', () => ({
  sandboxProjectDeleted: (...a: unknown[]) => h.sandboxProjectDeleted(...a),
  sandboxAccessChanged: (...a: unknown[]) => h.sandboxAccessChanged(...a),
}))
// The real logs client, over the orchestrator double above (vitest.setup.ts stubs it for every other test).
vi.unmock('@/lib/logs/orchestratorLogs')

import { readdirSync, readFileSync, statSync } from 'fs'
import path from 'path'
import { teardownProject, TEARDOWN_STEPS } from './projectTeardown'

const PROJECT = { id: 'p1', userId: 'owner-1' }
const ACTOR = { actorUserId: 'admin-9' }

const agentBodies = (path: string) => h.agent.mock.calls
  .filter(c => c[0] === path)
  .map(c => JSON.parse((c[1] as { body: string }).body))

beforeEach(() => {
  vi.clearAllMocks()
  vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  vi.spyOn(console, 'log').mockImplementation(() => undefined)
  h.events.length = 0
  h.archiveSql.length = 0
  h.archiveFails = false
  h.capturedFindMany.mockImplementation(async () => { h.events.push('collect bodies'); return [] })
  h.jobsUpdateMany.mockImplementation(async () => { h.events.push('cancel jobs'); return { count: 0 } })
  h.scanJobs.mockImplementation(async () => { h.events.push('read ai runs'); return [] })
  h.conversations.mockImplementation(async () => { h.events.push('read chats'); return [] })
  h.authorizationCount.mockResolvedValue(0)
  h.projectDelete.mockImplementation(async ({ where }: { where: { id: string } }) => {
    h.events.push(`delete ${where.id}`)
    return { id: where.id }
  })
  h.orchestrator.mockImplementation(async (url: string, init?: { method?: string }) => {
    const path = new URL(url).pathname
    if (path.startsWith('/logs/')) {
      h.events.push('delete logs')
      return { ok: true, status: 200, json: async () => ({ success: true, removed: true, bytes: 10 }) }
    }
    if (path.endsWith('/files')) h.events.push('delete files')
    else if (path.endsWith('/partial/all')) h.events.push('list partials')
    else h.events.push(`stop ${path.split('/')[1]}`)
    return { ok: true, json: async () => ({ deleted: [], runs: [] }), method: init?.method }
  })
  h.agent.mockImplementation(async (path: string) => {
    h.events.push(`agent ${path}`)
    return { ok: true, status: 200, json: async () => ({ stopped: false }) }
  })
  h.purge.mockImplementation(async (pid: string) => { h.events.push(`purge ${pid}`) })
  h.gc.mockImplementation(async () => { h.events.push('gc bodies'); return { deleted: 0 } })
  h.graphRun.mockImplementation(async () => { h.events.push('clear graph'); return { records: [] } })
  h.sandboxProjectDeleted.mockReset().mockImplementation(async (pid: string) => { h.events.push(`stop sandboxes ${pid}`); return { stopped: 1 } })
  h.sandboxAccessChanged.mockReset().mockImplementation(async (ids: string[]) => { h.events.push(`reconcile sandboxes ${ids.join(',')}`); return { stopped: 0 } })
})

describe('the steps of the project delete, in its order', () => {
  test('every step runs once, in order, and reports ok', async () => {
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(result.steps.map(s => s.step)).toEqual([...TEARDOWN_STEPS])
    expect(result.steps.filter(s => s.outcome !== 'ok')).toEqual([{ step: 'gc_bodies', outcome: 'skipped' }])
    // Work stops first, the archive comes before the row, the workspace only once
    // the row is gone, then the files and the graph.
    const first = (e: string) => h.events.findIndex(x => x.startsWith(e))
    expect(first('collect bodies')).toBeLessThan(first('cancel jobs'))
    expect(first('cancel jobs')).toBeLessThan(first('agent /graph/triage'))
    expect(first('agent /graph/triage')).toBeLessThan(first('read chats'))
    expect(first('read chats')).toBeLessThan(first('stop recon'))
    expect(first('stop recon')).toBeLessThan(first('stop sandboxes'))
    expect(first('stop sandboxes')).toBeLessThan(first('delete p1'))
    expect(first('delete p1')).toBeLessThan(first('purge p1'))
    expect(first('purge p1')).toBeLessThan(first('delete files'))
    expect(first('delete files')).toBeLessThan(first('delete logs'))
    expect(first('delete logs')).toBeLessThan(first('clear graph'))
  })

  test('the scan stops are the project-level ones the route always made', async () => {
    await teardownProject(PROJECT, ACTOR)
    const urls = h.orchestrator.mock.calls.map(c => String(c[0]))
    for (const stop of ['/recon/p1/stop?graceful=false', '/gvm/p1/stop?ingest=false',
      '/github-hunt/p1/stop?ingest=false', '/supply-chain/p1/stop', '/trufflehog/p1/stop-all', '/recon/p1/partial/all']) {
      expect(urls.some(u => u.endsWith(stop))).toBe(true)
    }
    expect(urls.some(u => u.endsWith('/project/p1/files'))).toBe(true)
    const logs = h.orchestrator.mock.calls.filter(c => String(c[0]).endsWith('/logs/projects/p1'))
    expect(logs).toHaveLength(1)
    expect(logs[0][1]).toMatchObject({ method: 'DELETE' })
  })

  test('Core plugin jobs are stopped only where a plugin is installed, and one still running is reported', async () => {
    const asked = () => h.orchestrator.mock.calls.map(c => String(c[0])).filter(u => u.endsWith('/core-plugin-jobs/p1/stop-all'))
    const stopped = (r: { steps: { step: string; outcome: string }[] }) => r.steps.find(s => s.step === 'stop_scans')?.outcome
    expect(stopped(await teardownProject(PROJECT, ACTOR))).toBe('ok')
    expect(asked()).toEqual([])
    core.CORE_RECORD = { sha256: 'a', plugins: [] }
    try {
      const orchestrator = h.orchestrator.getMockImplementation()!
      for (const [still_running, outcome] of [[0, 'ok'], [1, 'failed']] as const) {
        h.orchestrator.mockImplementation(async (url: string, init?: { method?: string }) =>
          url.endsWith('/core-plugin-jobs/p1/stop-all') ? { ok: true, json: async () => ({ still_running }) } : orchestrator(url, init))
        expect(stopped(await teardownProject(PROJECT, ACTOR))).toBe(outcome)
      }
      expect(asked()).toHaveLength(2)
    } finally {
      core.CORE_RECORD = null
    }
  })

  test('captured bodies are listed before the delete and collected after it', async () => {
    h.capturedFindMany.mockImplementation(async () => {
      h.events.push('collect bodies')
      return [{ reqBodyRef: 'a'.repeat(64), respBodyRef: null }]
    })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(h.capturedFindMany).toHaveBeenCalledWith({
      where: { projectId: 'p1' }, select: { reqBodyRef: true, respBodyRef: true },
    })
    expect(h.gc).toHaveBeenCalledWith(['a'.repeat(64), null])
    expect(h.events.indexOf('gc bodies')).toBeGreaterThan(h.events.indexOf('delete p1'))
    expect(result.steps.find(s => s.step === 'gc_bodies')?.outcome).toBe('ok')
  })
})

describe('the tenant is the project owner', () => {
  test('the triage stop names the project owner, never the actor', async () => {
    await teardownProject(PROJECT, ACTOR)
    expect(agentBodies('/graph/triage')).toEqual([{ op: 'stop_run', user_id: 'owner-1', project_id: 'p1' }])
  })

  test('each chat stop names the conversation owner', async () => {
    h.conversations.mockResolvedValue([{ userId: 'owner-1', sessionId: 's1' }])
    await teardownProject(PROJECT, ACTOR)
    expect(agentBodies('/agent-session/stop')).toEqual([{ user_id: 'owner-1', project_id: 'p1', session_id: 's1' }])
  })
})

describe('best-effort steps report a failure and the teardown goes on', () => {
  test('every best-effort step failing still deletes the project', async () => {
    h.capturedFindMany.mockRejectedValue(new Error('db'))
    h.jobsUpdateMany.mockRejectedValue(new Error('db'))
    h.conversations.mockRejectedValue(new Error('db'))
    h.agent.mockRejectedValue(new Error('agent down'))
    h.orchestrator.mockRejectedValue(new Error('orchestrator down'))
    h.purge.mockRejectedValue(new Error('agent down'))
    h.graphRun.mockRejectedValue(new Error('neo4j down'))
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(h.projectDelete).toHaveBeenCalledOnce()
    const outcome = Object.fromEntries(result.steps.map(s => [s.step, s.outcome]))
    expect(outcome).toMatchObject({
      collect_body_refs: 'failed', cancel_jobs: 'failed', stop_triage: 'failed', stop_chats: 'failed',
      stop_scans: 'failed', archive_authorizations: 'ok', delete_project: 'ok', purge_workspace: 'failed',
      delete_files: 'failed', delete_logs: 'failed', clear_graph: 'failed',
    })
  })

  test('an agent that answers an error marks the triage stop failed', async () => {
    h.agent.mockResolvedValue({ ok: false, status: 503, json: async () => ({ error: 'down', code: 'busy' }) })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.steps.find(s => s.step === 'stop_triage')?.outcome).toBe('failed')
    expect(result.ok).toBe(true)
  })
})

describe('the two steps that stop the teardown', () => {
  test('an archive failure stops before anything is deleted', async () => {
    h.authorizationCount.mockResolvedValue(1)
    h.archiveFails = true
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result).toMatchObject({ ok: false, failedStep: 'archive_authorizations', code: 'authorization_archive_failed' })
    expect(result.steps.at(-1)).toEqual({ step: 'archive_authorizations', outcome: 'failed' })
    expect(h.projectDelete).not.toHaveBeenCalled()
    expect(h.purge).not.toHaveBeenCalled()
    expect(h.events).not.toContain('delete files')
    expect(h.events).not.toContain('delete logs')
    expect(h.events).not.toContain('clear graph')
  })

  test('the archive records why: project_deleted by default, the caller\'s reason otherwise', async () => {
    h.authorizationCount.mockResolvedValue(1)
    await teardownProject(PROJECT, ACTOR)
    await teardownProject(PROJECT, { ...ACTOR, archiveReason: 'user_deleted' })
    const inserts = h.archiveSql.filter(s => s.sql.includes('INSERT'))
    expect(inserts.map(s => s.params)).toEqual([['p1', 'project_deleted'], ['p1', 'user_deleted']])
  })

  test('a row already gone reports project_not_found and stops', async () => {
    const gone = Object.assign(new Error('Record to delete does not exist.'), { code: 'P2025' })
    h.projectDelete.mockRejectedValue(gone)
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result).toMatchObject({ ok: false, failedStep: 'delete_project', code: 'project_not_found', error: gone })
    expect(h.purge).not.toHaveBeenCalled()
    expect(h.graphRun).not.toHaveBeenCalled()
  })

  test('any other delete failure carries the error for the caller to answer', async () => {
    const boom = Object.assign(new Error('timeout'), { code: 'P2024' })
    h.projectDelete.mockRejectedValue(boom)
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result).toMatchObject({ ok: false, failedStep: 'delete_project', code: 'delete_failed', error: boom })
  })
})

describe('the logs and the AI-attack outputs (LOGS_MANAGEMENT §7.1)', () => {
  const RUN_A = '0f8e2c4a-1b3d-4e5f-8a9b-0c1d2e3f4a5b'
  const RUN_B = 'a1b2c3d4-e5f6-4a7b-8c9d-e0f1a2b3c4d5'
  const filesBodies = () => h.orchestrator.mock.calls
    .filter(c => String(c[0]).endsWith('/project/p1/files'))
    .map(c => JSON.parse((c[1] as { body: string }).body))

  test('delete_logs comes right after delete_files and before clear_graph', () => {
    const at = (step: string) => TEARDOWN_STEPS.indexOf(step as never)
    expect(at('delete_logs')).toBe(at('delete_files') + 1)
    expect(at('delete_logs')).toBeLessThan(at('clear_graph'))
  })

  test('the AI-attack run ids are read before the row goes and sent in the delete_files body; anything not a uuid is left out', async () => {
    h.scanJobs.mockImplementation(async () => {
      h.events.push('read ai runs')
      return [{ runId: RUN_A }, { runId: '' }, { runId: null }, { runId: 'skeleton-1' }, { runId: RUN_B }, { runId: RUN_A },
        { runId: `${RUN_A}/../x` }]
    })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(h.scanJobs).toHaveBeenCalledWith({ where: { projectId: 'p1', kind: 'ai_attack' }, select: { runId: true } })
    expect(h.events.indexOf('read ai runs')).toBeLessThan(h.events.indexOf('delete p1'))
    expect(filesBodies()).toEqual([{ ai_attack_run_ids: [RUN_A, RUN_B] }])
    const filesCall = h.orchestrator.mock.calls.find(c => String(c[0]).endsWith('/project/p1/files'))!
    expect(filesCall[1]).toMatchObject({ method: 'DELETE', headers: { 'Content-Type': 'application/json' } })
    expect(result.steps.find(s => s.step === 'delete_files')?.outcome).toBe('ok')
  })

  test('a project with no AI-attack run sends an empty list', async () => {
    await teardownProject(PROJECT, ACTOR)
    expect(filesBodies()).toEqual([{ ai_attack_run_ids: [] }])
  })

  // Distinct canonical uuids; the orchestrator refuses a body over 10,000 whole.
  const manyRunIds = (n: number) => Array.from({ length: n }, (_, i) => `${i.toString(16).padStart(8, '0')}-0000-4000-8000-000000000000`)

  test('2,500 run ids go out in three calls of at most 1,000, each id exactly once', async () => {
    const ids = manyRunIds(2500)
    h.scanJobs.mockResolvedValue(ids.map(runId => ({ runId })))
    const result = await teardownProject(PROJECT, ACTOR)
    const sent = filesBodies().map(b => b.ai_attack_run_ids as string[])
    expect(sent.map(c => c.length)).toEqual([1000, 1000, 500])
    expect(sent.flat()).toEqual(ids)
    expect(new Set(sent.flat()).size).toBe(2500)
    expect(result.steps.find(s => s.step === 'delete_files')?.outcome).toBe('ok')
  })

  test('a refused chunk marks delete_files failed; the next chunk is still sent and the teardown goes on', async () => {
    h.scanJobs.mockResolvedValue(manyRunIds(2500).map(runId => ({ runId })))
    const base = h.orchestrator.getMockImplementation()!
    let filesCalls = 0
    h.orchestrator.mockImplementation(async (url: string, init?: { method?: string }) => {
      if (!String(url).endsWith('/project/p1/files')) return base(url, init)
      filesCalls += 1
      return filesCalls === 2
        ? { ok: false, status: 400, json: async () => ({ detail: { code: 'invalid_run_id' } }) }
        : base(url, init)
    })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(filesBodies()).toHaveLength(3)
    const outcome = Object.fromEntries(result.steps.map(s => [s.step, s.outcome]))
    expect(outcome).toMatchObject({ delete_files: 'failed', delete_logs: 'ok', clear_graph: 'ok' })
  })

  test('an orchestrator that stops answering mid-way: no more chunks, delete_files failed', async () => {
    h.scanJobs.mockResolvedValue(manyRunIds(2500).map(runId => ({ runId })))
    const base = h.orchestrator.getMockImplementation()!
    let filesCalls = 0
    h.orchestrator.mockImplementation(async (url: string, init?: { method?: string }) => {
      if (!String(url).endsWith('/project/p1/files')) return base(url, init)
      filesCalls += 1
      if (filesCalls === 2) throw new TypeError('fetch failed')
      return base(url, init)
    })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(filesBodies()).toHaveLength(2)
    expect(result.steps.find(s => s.step === 'delete_files')?.outcome).toBe('failed')
  })

  test('run ids that could not be read: the other files still go, and delete_files reports failed (those folders stay)', async () => {
    h.scanJobs.mockRejectedValue(new Error('db'))
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(h.projectDelete).toHaveBeenCalledOnce()
    expect(filesBodies()).toEqual([{ ai_attack_run_ids: [] }])
    expect(result.steps.find(s => s.step === 'delete_files')?.outcome).toBe('failed')
  })

  test('a failing delete_logs is reported like a failing delete_files, and the teardown goes on to the graph', async () => {
    const answers = (logs: () => Promise<unknown>, files: () => Promise<unknown>) => {
      const base = h.orchestrator.getMockImplementation()!
      h.orchestrator.mockImplementation(async (url: string, init?: { method?: string }) => {
        const path = new URL(url).pathname
        if (path.startsWith('/logs/')) { h.events.push('delete logs'); return logs() }
        if (path.endsWith('/files')) { h.events.push('delete files'); return files() }
        return base(url, init)
      })
    }
    const refusal = async () => ({ ok: false, status: 503, json: async () => ({ detail: 'logs_unavailable' }) })
    const ok = async () => ({ ok: true, status: 200, json: async () => ({ deleted: [] }) })

    answers(refusal, ok)
    let result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    let outcome = Object.fromEntries(result.steps.map(s => [s.step, s.outcome]))
    expect(outcome).toMatchObject({ delete_files: 'ok', delete_logs: 'failed', clear_graph: 'ok' })
    expect(h.events.indexOf('clear graph')).toBeGreaterThan(h.events.indexOf('delete logs'))

    h.events.length = 0
    answers(async () => { throw new TypeError('fetch failed') }, refusal)
    result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    outcome = Object.fromEntries(result.steps.map(s => [s.step, s.outcome]))
    expect(outcome).toMatchObject({ delete_files: 'failed', delete_logs: 'failed', clear_graph: 'ok' })
  })

  test('a teardown stopped at the row never deletes the logs', async () => {
    h.projectDelete.mockRejectedValue(Object.assign(new Error('timeout'), { code: 'P2024' }))
    await teardownProject(PROJECT, ACTOR)
    expect(h.events).not.toContain('delete logs')
  })
})

describe('the Kali sandboxes (group 1, TD-27): no instance mounts the project while it is deleted', () => {
  test('stop_sandboxes comes right after the scans stop, before the archive, the row delete and the purge', () => {
    const at = (step: string) => TEARDOWN_STEPS.indexOf(step as never)
    expect(at('stop_sandboxes')).toBe(at('stop_scans') + 1)
    expect(at('stop_sandboxes')).toBeLessThan(at('archive_authorizations'))
    expect(at('stop_sandboxes')).toBeLessThan(at('delete_project'))
    expect(at('stop_sandboxes')).toBeLessThan(at('purge_workspace'))
  })

  test('every instance mounting the project is stopped before the row and the folder go; the actor is the request\'s', async () => {
    h.authorizationCount.mockResolvedValue(1)
    const result = await teardownProject(PROJECT, ACTOR)
    expect(h.sandboxProjectDeleted).toHaveBeenCalledWith('p1')
    const first = (e: string) => h.events.findIndex(x => x.startsWith(e))
    expect(first('stop sandboxes p1')).toBeLessThan(first('archive p1'))
    expect(first('stop sandboxes p1')).toBeLessThan(first('delete p1'))
    expect(first('stop sandboxes p1')).toBeLessThan(first('purge p1'))
    expect(result.steps.find(s => s.step === 'stop_sandboxes')?.outcome).toBe('ok')
  })

  test('one more pass once the row is gone and before the purge: an instance an ensure started meanwhile stops too', async () => {
    await teardownProject(PROJECT, ACTOR)
    expect(h.sandboxProjectDeleted.mock.calls).toEqual([['p1'], ['p1']])
    const stops = h.events.map((e, i) => [e, i] as const).filter(([e]) => e === 'stop sandboxes p1').map(([, i]) => i)
    expect(stops).toHaveLength(2)
    expect(stops[1]).toBeGreaterThan(h.events.indexOf('delete p1'))
    expect(stops[1]).toBeLessThan(h.events.indexOf('purge p1'))
  })

  test('the second pass failing marks stop_sandboxes failed; the purge still runs', async () => {
    h.sandboxProjectDeleted
      .mockResolvedValueOnce({ stopped: 0 })
      .mockResolvedValueOnce({ error: 'orchestrator_unreachable', stopped: 0 })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.steps.find(s => s.step === 'stop_sandboxes')?.outcome).toBe('failed')
    expect(h.purge).toHaveBeenCalledWith('p1')
  })

  test('nothing mounted the project (none stopped) records ok', async () => {
    h.sandboxProjectDeleted.mockResolvedValue({ stopped: 0 })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.steps.find(s => s.step === 'stop_sandboxes')?.outcome).toBe('ok')
  })

  test('a failed stop is recorded and does not block the delete (the next ensure or a kept retry stops it)', async () => {
    h.sandboxProjectDeleted.mockResolvedValue({ error: 'orchestrator_unreachable', stopped: 0 })
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(result.steps.find(s => s.step === 'stop_sandboxes')?.outcome).toBe('failed')
    expect(h.projectDelete).toHaveBeenCalledOnce()
    expect(h.purge).toHaveBeenCalledWith('p1')
  })

  test('a hook that throws (it should not) is a failed step too', async () => {
    h.sandboxProjectDeleted.mockRejectedValue(new Error('boom'))
    h.sandboxAccessChanged.mockRejectedValue(new Error('boom'))
    const result = await teardownProject(PROJECT, ACTOR)
    expect(result.ok).toBe(true)
    expect(result.steps.find(s => s.step === 'stop_sandboxes')?.outcome).toBe('failed')
  })

  test('once the row is gone, the owner is reconciled (an owner left with no project is stopped)', async () => {
    await teardownProject(PROJECT, ACTOR)
    expect(h.sandboxAccessChanged).toHaveBeenCalledWith(['owner-1'])
    const first = (e: string) => h.events.findIndex(x => x.startsWith(e))
    expect(first('reconcile sandboxes owner-1')).toBeGreaterThan(first('delete p1'))
  })

  test('a teardown stopped before the row went reconciles nobody and makes no second pass', async () => {
    h.authorizationCount.mockResolvedValue(1)
    h.archiveFails = true
    await teardownProject(PROJECT, ACTOR)
    h.archiveFails = false
    h.projectDelete.mockRejectedValue(Object.assign(new Error('gone'), { code: 'P2025' }))
    await teardownProject(PROJECT, ACTOR)
    expect(h.sandboxAccessChanged).not.toHaveBeenCalled()
    expect(h.sandboxProjectDeleted).toHaveBeenCalledTimes(2)
  })

  test('the three callers delete a project only through the teardown, so each one stops its sandboxes', () => {
    const SRC = path.resolve(__dirname, '..')
    for (const caller of ['app/api/projects/[id]/route.ts', 'app/api/users/[id]/route.ts', 'lib/authz/adminProjects.ts']) {
      expect([caller, readFileSync(path.join(SRC, caller), 'utf8').includes('teardownProject(')]).toEqual([caller, true])
    }
    const deleters: string[] = []
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = path.join(dir, name)
        if (statSync(full).isDirectory()) {
          if (name !== 'node_modules' && name !== '__testing__') walk(full)
        } else if (/\.(ts|tsx)$/.test(name) && !/\.test\.(ts|tsx)$/.test(name)
          && /\bproject\.(delete|deleteMany)\(/.test(readFileSync(full, 'utf8'))) {
          deleters.push(path.relative(SRC, full))
        }
      }
    }
    walk(SRC)
    expect(deleters).toEqual(['lib/projectTeardown.ts'])
  })
})
