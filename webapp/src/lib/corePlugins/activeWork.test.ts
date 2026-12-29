/**
 * What an installation would cut off: every kind of run of every project, and never "nothing" when a
 * service did not answer.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  scans: [] as { kind: string; project_id: string; status: string }[],
  sessions: [] as object[],
  codefix: [] as string[],
  down: [] as string[],
  rows: { dispatching: [] as object[], triage: [] as object[], applies: [] as object[], held: [] as object[] },
  where: {} as Record<string, unknown>,
}))
const answer = (source: string, body: () => unknown) => {
  if (h.down.includes(source)) throw new Error('ECONNREFUSED')
  return new Response(JSON.stringify(body()), { status: 200 })
}
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: async () => answer('scans', () => ({ scans: h.scans })) }))
vi.mock('@/lib/prisma', () => ({
  default: {
    jobQueue: { findMany: async ({ where }: { where: unknown }) => { h.where.jobs = where; return h.rows.dispatching } },
    triageRun: { findMany: async ({ where }: { where: unknown }) => { h.where.triage = where; return h.rows.triage } },
    nodeFilterRun: { findMany: async ({ where }: { where: unknown }) => { h.where.applies = where; return h.rows.applies } },
    project: { findMany: async ({ where }: { where: { id?: { in: string[] } } }) => !where.id ? h.rows.held : where.id.in.filter((id) => id !== 'gone').map((id) => ({ id, name: `Project ${id}` })) },
  },
}))

import { activeWork, asImport, workRefusal } from './activeWork'

const session = (projectId: string, running: boolean) => ({
  user_id: 'u1', project_id: projectId, session_id: 's', running, connected: true, started_at: null,
})
const fresh = () => new Date()
const old = new Date(0)

beforeEach(() => {
  h.scans = []
  h.sessions = []
  h.codefix = []
  h.down = []
  h.rows = { dispatching: [], triage: [], applies: [], held: [] }
  vi.stubGlobal('fetch', async () => answer('agent', () => ({ sessions: h.sessions, codefix_projects: h.codefix })))
  for (const m of ['warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
})
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

it('is nothing on a quiet instance: an open chat with no run is not work', async () => {
  h.sessions = [session('p1', false)]
  h.rows.triage = [{ projectId: 'p1', heartbeatAt: old }]
  h.rows.applies = [{ projectId: 'p1', heartbeatAt: old }]
  expect(await activeWork()).toEqual({ running: [], unverified: [] })
  expect(h.where).toMatchObject({ jobs: { status: 'dispatching' }, applies: { status: 'running' } })
})

it('names every kind of run with its project, once each', async () => {
  h.scans = [
    { kind: 'full_recon', project_id: 'p1', status: 'running' },
    { kind: 'full_recon', project_id: 'p1', status: 'running' },
    { kind: 'something_new', project_id: 'gone', status: 'running' },
  ]
  h.sessions = [session('p2', true)]
  h.codefix = ['p6']
  h.rows = {
    dispatching: [{ kind: 'gvm', projectId: 'p3' }],
    triage: [{ projectId: 'p4', heartbeatAt: fresh() }],
    applies: [{ projectId: 'p5', heartbeatAt: fresh() }],
    held: [
      { id: 'p7', activationState: 'activating', activationStartedAt: fresh() },
      { id: 'p8', activationState: 'transfer_split', activationStartedAt: fresh() },
      // Left by a process that died, and a transfer nobody works on now.
      { id: 'p9', activationState: 'activating', activationStartedAt: old },
      { id: 'p9', activationState: 'transfer_split', activationStartedAt: null },
    ],
  }
  const { running, unverified } = await activeWork()
  expect(unverified).toEqual([])
  expect(running).toEqual(expect.arrayContaining([
    'a CodeFix run on Project p6', 'a version activation on Project p7', 'an ownership transfer on Project p8',
  ]))
  expect(running.map((r) => r.replace(/^.* on /, ''))).toEqual(
    ['Project p1', 'a deleted project', 'Project p3', 'Project p2', 'Project p6', 'Project p4', 'Project p5', 'Project p7', 'Project p8'])
})

it('counts a project import until it ends, also one that fails', async () => {
  let finish = () => {}
  const first = asImport(() => new Promise<void>((resolve) => { finish = resolve }))
  await expect(asImport(async () => { throw new Error('bad archive') })).rejects.toThrow('bad archive')
  expect((await activeWork()).running).toEqual(['a project import'])
  finish()
  await first
  expect((await activeWork()).running).toEqual([])
})

it('says which service did not answer, and still names what the other one runs', async () => {
  h.down = ['scans']
  h.sessions = [session('p2', true)]
  expect(await activeWork()).toEqual({ running: ['an agent run on Project p2'], unverified: ['scans'] })
  h.down = ['scans', 'agent']
  expect(await activeWork()).toEqual({ running: [], unverified: ['scans', 'agent'] })
})

it('refuses in the words of what was asked for', async () => {
  expect(await workRefusal('Installing', 'installed')).toBeNull()
  h.sessions = [session('p1', true)]
  expect(await workRefusal('Removing', 'removed')).toEqual({
    code: 'work_running', work: ['an agent run on Project p1'], message: 'Stop what is running first: an agent run on Project p1. Removing restarts RedAmon.',
  })
  h.sessions = []
  h.down = ['scans', 'agent']
  expect(await workRefusal('Installing', 'installed')).toEqual({
    code: 'work_unknown', work: [], message: 'RedAmon could not check whether a scan or an agent run is under way, so nothing was installed. Try again.',
  })
})
