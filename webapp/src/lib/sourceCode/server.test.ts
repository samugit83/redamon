/**
 * White-box source code, server side: source validation, a ready snapshot becoming current, and the
 * collection of snapshots nobody needs (never the current one, a pinned one or one being built).
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

const h = vi.hoisted(() => ({
  source: null as null | { currentSnapshotId: string | null },
  snaps: [] as Array<Record<string, unknown>>,
  pins: [] as Array<{ snapshotId: string; _count: { _all: number } }>,
  agent: [] as Array<[string, string]>,
  agentOk: true,
}))

vi.mock('@/lib/agentFetch', () => ({
  agentFetch: vi.fn(async (path: string, init: RequestInit) => {
    h.agent.push([init.method ?? 'GET', path])
    return new Response(JSON.stringify({ started: true, cancelled: [] }), { status: h.agentOk ? 202 : 500 })
  }),
}))
vi.mock('@/lib/prisma', () => {
  const find = (id: string) => h.snaps.find((s) => s.id === id) ?? null
  return {
    default: {
      projectCodeSource: {
        findUnique: async () => h.source,
        update: async ({ data }: { data: { currentSnapshotId: string } }) => { h.source = { ...h.source!, ...data } },
      },
      codeSnapshot: {
        findUnique: async ({ where }: { where: { id: string } }) => find(where.id),
        findMany: async () => [...h.snaps].sort((a, b) => (b.createdAt as Date).getTime() - (a.createdAt as Date).getTime()),
        update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => { Object.assign(find(where.id)!, data) },
        create: async ({ data }: { data: Record<string, unknown> }) => { const row = { id: `snap${h.snaps.length + 1}`, ...data, createdAt: new Date() }; h.snaps.push(row); return row },
        delete: async ({ where }: { where: { id: string } }) => { h.snaps = h.snaps.filter((s) => s.id !== where.id) },
        updateMany: async ({ where, data }: { where: Record<string, unknown>; data: Record<string, unknown> }) => {
          const w = where as { projectId: string; status?: { in: string[] }; briefStatus?: string; updatedAt: { lt: Date } }
          for (const s of h.snaps) {
            if (s.projectId !== w.projectId || !((s.updatedAt as Date) < w.updatedAt.lt)) continue
            if (w.status && !w.status.in.includes(s.status as string)) continue
            if (w.briefStatus && s.briefStatus !== w.briefStatus) continue
            Object.assign(s, data)
          }
        },
      },
      agentSessionMode: { groupBy: async () => h.pins },
    },
  }
})

import { applyStatus, collectGarbage, failStaleJobs, parseSource, startSnapshot } from './server'

const at = (min: number) => new Date(Date.UTC(2026, 10, 27, 10, min))

beforeEach(() => {
  h.source = { currentSnapshotId: null }
  h.snaps = []
  h.pins = []
  h.agent = []
  h.agentOk = true
})

describe('parseSource', () => {
  test('a workspace folder, cleaned, never escaping', () => {
    expect(parseSource({ kind: 'workspace', path: '/app-src/' })).toMatchObject({ kind: 'workspace', sourceRef: { path: 'app-src' }, label: 'workspace:app-src' })
    expect(parseSource({ kind: 'workspace', path: '../etc' })).toMatchObject({ field: 'path' })
    expect(parseSource({ kind: 'workspace', path: 'a', excludes: ['tests/**', '../x'] })).toMatchObject({ field: 'excludes' })
  })

  test('a GitHub repository as owner/repo with an optional ref and subfolder', () => {
    expect(parseSource({ kind: 'github', owner: 'acme/shop-api.git', ref: 'main', subpath: 'api' }))
      .toMatchObject({ kind: 'github', sourceRef: { owner: 'acme', repo: 'shop-api', ref: 'main', subpath: 'api' }, label: 'acme/shop-api' })
    expect(parseSource({ kind: 'github', owner: 'acme' })).toMatchObject({ field: 'repo' })
    expect(parseSource({ kind: 'github', owner: 'a/b', ref: 'x y' })).toMatchObject({ field: 'ref' })
    expect(parseSource({ kind: 'svn' })).toMatchObject({ field: 'kind' })
  })
})

describe('snapshots', () => {
  test('starting writes a pending row and sends the token only to the agent call', async () => {
    const src = parseSource({ kind: 'github', owner: 'acme/app' }) as Exclude<ReturnType<typeof parseSource>, { error: string }>
    const out = await startSnapshot({ projectId: 'P1', actorId: 'alice', source: src, githubToken: 'ghp_secret' })
    expect(out).toEqual({ snapshotId: 'snap1' })
    expect(h.snaps[0]).toMatchObject({ status: 'pending', createdById: 'alice', kind: 'github' })
    expect(JSON.stringify(h.snaps[0])).not.toContain('ghp_secret')
    expect(h.agent).toEqual([['POST', '/code-intel/snapshots']])
  })

  test('an agent refusal marks the row failed', async () => {
    h.agentOk = false
    const src = parseSource({ kind: 'workspace', path: 'x' }) as Exclude<ReturnType<typeof parseSource>, { error: string }>
    const out = await startSnapshot({ projectId: 'P1', actorId: 'alice', source: src })
    expect(out).toMatchObject({ status: 502 })
    expect(h.snaps[0].status).toBe('failed')
  })

  test('a ready snapshot becomes current unless a newer one already is', async () => {
    h.snaps = [{ id: 'old', projectId: 'P1', status: 'indexing', createdAt: at(1) },
               { id: 'new', projectId: 'P1', status: 'ready', createdAt: at(2) }]
    h.source = { currentSnapshotId: 'new' }
    await applyStatus('old', 'P1', { status: 'ready', manifestSha256: 'c'.repeat(64) })
    expect(h.source.currentSnapshotId).toBe('new')
    h.snaps.push({ id: 'newest', projectId: 'P1', status: 'indexing', createdAt: at(3) })
    await applyStatus('newest', 'P1', { status: 'ready', manifestSha256: 'd'.repeat(64) })
    expect(h.source.currentSnapshotId).toBe('newest')
    expect(await applyStatus('newest', 'P-other', { status: 'ready' })).toBe(false)
  })

  test('garbage collection keeps the current, the pinned, the in-progress and the newest failed', async () => {
    h.snaps = [
      { id: 'cur', status: 'ready', createdAt: at(5) },
      { id: 'pinned', status: 'ready', createdAt: at(1) },
      { id: 'idle', status: 'ready', createdAt: at(2) },
      { id: 'building', status: 'indexing', createdAt: at(6) },
      { id: 'failed2', status: 'failed', createdAt: at(4) },
      { id: 'failed1', status: 'failed', createdAt: at(3) },
    ]
    h.source = { currentSnapshotId: 'cur' }
    h.pins = [{ snapshotId: 'pinned', _count: { _all: 2 } }]
    const removed = await collectGarbage('P1')
    expect(removed.sort()).toEqual(['failed1', 'idle'])
    expect(h.snaps.map((s) => s.id).sort()).toEqual(['building', 'cur', 'failed2', 'pinned'])
    expect(h.agent.every(([m, p]) => m === 'DELETE' && p.includes('projectId=P1'))).toBe(true)
  })

  test('a snapshot the agent could not delete keeps its row', async () => {
    h.snaps = [{ id: 'idle', status: 'ready', createdAt: at(2) }]
    h.agentOk = false
    expect(await collectGarbage('P1')).toEqual([])
    expect(h.snaps).toHaveLength(1)
  })
})

describe('review 2026-11-28', () => {
  test('a ready snapshot never goes back to another status (a cancelled brief, a late retry)', async () => {
    h.source = { currentSnapshotId: 'snapA' }
    h.snaps = [{ id: 'snapA', projectId: 'p1', createdAt: at(1), status: 'ready', briefStatus: 'building' }]
    expect(await applyStatus('snapA', 'p1', { status: 'failed', briefStatus: 'failed', error: 'The brief was cancelled.' })).toBe(true)
    expect(h.snaps[0]).toMatchObject({ status: 'ready', briefStatus: 'failed', error: 'The brief was cancelled.' })
    await applyStatus('snapA', 'p1', { status: 'materializing' })
    expect(h.snaps[0].status).toBe('ready')
    expect(h.source?.currentSnapshotId).toBe('snapA')
  })
})

describe('stale jobs (review 2026-11-28)', () => {
  test('a step that has not moved for the stale time is failed, so the tab stops polling and Refresh comes back', async () => {
    const now = new Date(Date.UTC(2026, 10, 27, 12, 0))
    const minutesAgo = (m: number) => new Date(now.getTime() - m * 60_000)
    h.snaps = [
      { id: 'stuck', projectId: 'p1', status: 'materializing', briefStatus: 'none', updatedAt: minutesAgo(31) },
      { id: 'moving', projectId: 'p1', status: 'indexing', briefStatus: 'none', updatedAt: minutesAgo(5) },
      { id: 'briefStuck', projectId: 'p1', status: 'ready', briefStatus: 'building', updatedAt: minutesAgo(91) },
      { id: 'briefSlow', projectId: 'p1', status: 'ready', briefStatus: 'building', updatedAt: minutesAgo(45) },
      { id: 'other', projectId: 'p2', status: 'pending', briefStatus: 'none', updatedAt: minutesAgo(600) },
    ]
    await failStaleJobs('p1', now)
    const by = Object.fromEntries(h.snaps.map((s) => [s.id, s]))
    expect(by.stuck).toMatchObject({ status: 'failed' })
    expect(by.moving).toMatchObject({ status: 'indexing' })
    expect(by.briefStuck).toMatchObject({ status: 'ready', briefStatus: 'failed' })
    expect(by.briefSlow).toMatchObject({ briefStatus: 'building' })
    expect(by.other).toMatchObject({ status: 'pending' })
  })
})
