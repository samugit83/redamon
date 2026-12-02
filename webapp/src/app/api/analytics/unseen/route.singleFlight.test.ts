/**
 * Concurrent unseen polls: identical questions from the same reader share one computation, and
 * each request is still authorized on its own. A different reader, project or watermark map never
 * joins another's computation (the filtered tabs are counted by in-process route calls that
 * authorize as the request that started them).
 *
 * Run: npx vitest run src/app/api/analytics/unseen/route.singleFlight.test.ts
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { NextResponse } from 'next/server'

const h = vi.hoisted(() => ({
  guardCalls: [] as Array<{ who: string; projectId: unknown }>,
  denied: new Set<string>(),
  labelRuns: 0,
  sourceCalls: [] as string[],
  release: null as null | (() => void),
}))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: vi.fn(async (req: { who: string }, _perm: string, opts: { projectId?: unknown }) => {
    h.guardCalls.push({ who: req.who, projectId: opts.projectId })
    if (h.denied.has(req.who)) return NextResponse.json({ error: 'Not found' }, { status: 404 })
    return {
      principal: { id: req.who }, actingAs: null, effective: { userId: req.who },
      access: { project: { id: opts.projectId, userId: 'owner-1' }, level: 'owner', toggles: { rawData: true }, via: 'owner' },
    }
  }),
}))

/** Every computation waits on this gate, so the test decides when it settles. */
let gate: Promise<void> = Promise.resolve()
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (cypher: string) => {
      if (cypher.includes('AS now')) return { records: [{ get: () => '2026-08-20T12:00:00.000Z' }] }
      h.labelRuns++
      await gate
      return { records: [{ get: () => 1 }] }
    },
    close: async () => undefined,
  }),
}))
vi.mock('./sources', () => ({
  LABEL_TABS: ['all'],
  ROUTE_TABS: ['secrets'],
  labelsForTab: () => ['Domain'],
  countUnseenRows: async (tab: string) => { h.sourceCalls.push(tab); await gate; return 2 },
}))

const route = await import('./route')

const T1 = '2026-08-01T00:00:00.000Z'
const ask = (who: string, projectId = 'p1', marks: Record<string, string> = { all: T1, secrets: T1 }) =>
  route.POST({ who, json: async () => ({ projectId, marks }) } as never)

beforeEach(() => {
  h.guardCalls.length = 0
  h.denied.clear()
  h.labelRuns = 0
  h.sourceCalls.length = 0
  gate = new Promise<void>(resolve => { h.release = resolve })
})

async function settle<T>(pending: Promise<T>[]): Promise<T[]> {
  await new Promise(r => setTimeout(r, 5))
  h.release!()
  return Promise.all(pending)
}

describe('single-flight', () => {
  test('two concurrent identical polls of one reader run one computation; both are authorized', async () => {
    const [a, b] = await settle([ask('alice'), ask('alice')])
    expect(h.labelRuns).toBe(1)
    expect(h.sourceCalls).toEqual(['secrets'])
    expect(h.guardCalls.map(c => c.who)).toEqual(['alice', 'alice'])
    const [ja, jb] = [await a.json(), await b.json()]
    expect(ja).toEqual(jb)
    expect(ja.counts).toEqual({ all: 1, secrets: 2 })
  })

  test('another reader on the same project and watermarks gets a computation of its own', async () => {
    await settle([ask('alice'), ask('bob')])
    expect(h.labelRuns).toBe(2)
    expect(h.sourceCalls).toHaveLength(2)
  })

  test('another project or another watermark map is another computation', async () => {
    await settle([ask('alice', 'p1'), ask('alice', 'p2'), ask('alice', 'p1', { all: '2026-08-02T00:00:00.000Z' })])
    expect(h.labelRuns).toBe(3)
  })

  test('a refused reader never joins a computation in flight', async () => {
    h.denied.add('mallory')
    const pending = [ask('alice'), ask('mallory')]
    const [ok, refused] = await settle(pending)
    expect(ok.status).toBe(200)
    expect(refused.status).toBe(404)
    expect(h.labelRuns).toBe(1)
  })

  test('nothing is kept once it settles: the next poll computes again', async () => {
    await settle([ask('alice')])
    gate = Promise.resolve()
    await ask('alice')
    expect(h.labelRuns).toBe(2)
  })
})
