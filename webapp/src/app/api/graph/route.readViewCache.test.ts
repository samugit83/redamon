/**
 * GET /api/graph caches the project's graph BEFORE any reader's view, and applies the reader's
 * view on every request (R#9): an owner and a read collaborator without Raw data & files get
 * different bodies and ETags from one cache entry, whoever filled it, and a browser holding one
 * reader's ETag never gets a 304 for the other's view. Concurrent misses run one read, and each
 * reader still gets its own view of it.
 *
 * Real guard, can(), projectAccess(), graphReadView, readLiveGraph, the formatter and the cache;
 * the session, Prisma and the graph session are doubles (sharedReads.ts).
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'
import { DateTime, int, type Integer } from 'neo4j-driver'
import { driverNode, driverRecord, driverRel } from './__testing__/driverValues'

const h = vi.hoisted(() => ({
  identity: vi.fn(), shares: new Map(), policy: { enabled: true } as unknown, models: {} as Record<string, unknown>, refused: vi.fn(),
  liveReads: 0,
  liveParams: [] as unknown[],
  gate: null as null | Promise<void>,
  reached: null as null | (() => void),
  records: [] as unknown[],
}))
vi.mock('@/lib/session', () => ({
  getAuthzIdentity: (...a: unknown[]) => h.identity(...a),
  getEffectiveUser: async () => {
    const id = await h.identity()
    return id ? { userId: (id.actingAs ?? id.principal).id } : null
  },
  mayActAs: async () => false,
}))
vi.mock('@/lib/prisma', async () => ({ default: (await import('@/lib/authz/__testing__/sharedReads')).sharedReadPrisma(h as never) }))

const THOUGHT = 'the agent thought about the target'
const props = (extra: Record<string, unknown> = {}) => ({ user_id: 'alice', project_id: 'P-alice', ...extra })
const SUBGRAPH = [
  driverRecord({
    n: driverNode(1, ['AttackChain'], props({ chain_id: 'c1', name: 'chain' })),
    r: driverRel(101, 1, 2, 'HAS_STEP'),
    m: driverNode(2, ['ChainStep'], props({ chain_id: 'c1', tool_name: 'execute_curl', thought: THOUGHT })),
  }),
]
vi.mock('@/app/api/graph/neo4j', () => ({
  neo4j: { int: (n: number) => n },
  getGraphSession: () => ({
    run: async (query: string, params?: unknown) => {
      if (/DETACH DELETE/.test(query)) return { records: [] }
      h.liveReads++
      h.liveParams.push(params)
      h.reached?.()
      if (h.gate) await h.gate
      return { records: h.records }
    },
    close: async () => undefined,
  }),
}))

import {
  COLLABORATOR, OWNER, RAW_COLLABORATOR, SHARED_PROJECT, endSharedReads, mentions, resetSharedReads, signInAs,
} from '@/lib/authz/__testing__/sharedReads'
import { clearCache, invalidateCache } from './cache'
import { GET } from './route'

const read = (headers: Record<string, string> = {}) =>
  GET(new NextRequest(`http://localhost:3000/api/graph?projectId=${SHARED_PROJECT}`, { headers }))

async function as(who: string, headers: Record<string, string> = {}) {
  signInAs(h as never, who)
  const res = await read(headers)
  const etag = res.headers.get('etag')
  return { status: res.status, etag, body: res.status === 200 ? await res.json() : null }
}

const stepOf = (body: { nodes: Array<{ type: string; properties: Record<string, unknown> }> }) =>
  body.nodes.find(n => n.type === 'ChainStep')!

beforeEach(async () => {
  await resetSharedReads(h as never)
  clearCache()
  h.models.conversation = { findMany: async () => [{ sessionId: 'c1' }] }
  h.liveReads = 0
  h.liveParams.length = 0
  h.gate = null
  h.reached = null
  h.records = SUBGRAPH
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(async () => {
  clearCache()
  await endSharedReads()
  vi.restoreAllMocks()
})

describe('one cache entry, a view per reader', () => {
  test('the owner fills the cache; the collaborator hits it and still gets the stripped view', async () => {
    const owner = await as(OWNER)
    const reader = await as(COLLABORATOR)
    expect(h.liveReads).toBe(1)
    expect(stepOf(owner.body!).properties.thought).toBe(THOUGHT)
    expect(stepOf(reader.body!).properties).not.toHaveProperty('thought')
    expect(stepOf(reader.body!).properties.tool_name).toBe('execute_curl')
    expect(reader.etag).not.toBe(owner.etag)
  })

  test('the collaborator fills the cache; the owner hits it and still gets the whole graph', async () => {
    const reader = await as(COLLABORATOR)
    const owner = await as(OWNER)
    expect(h.liveReads).toBe(1)
    expect(stepOf(reader.body!).properties).not.toHaveProperty('thought')
    expect(stepOf(owner.body!).properties.thought).toBe(THOUGHT)
  })

  test('a collaborator with Raw data & files gets what the owner gets, ETag included', async () => {
    const owner = await as(OWNER)
    const raw = await as(RAW_COLLABORATOR)
    expect(raw.body).toEqual(owner.body)
    expect(raw.etag).toBe(owner.etag)
  })

  test("the owner's ETag is no 304 for the collaborator, and the collaborator's none for the owner", async () => {
    const owner = await as(OWNER)
    const reader = await as(COLLABORATOR, { 'if-none-match': owner.etag! })
    expect(reader.status).toBe(200)
    expect(stepOf(reader.body!).properties).not.toHaveProperty('thought')
    const back = await as(OWNER, { 'if-none-match': reader.etag! })
    expect(back.status).toBe(200)
    expect(stepOf(back.body!).properties.thought).toBe(THOUGHT)
    // Each reader's own ETag still revalidates its own view.
    expect((await as(COLLABORATOR, { 'if-none-match': reader.etag! })).status).toBe(304)
    expect((await as(OWNER, { 'if-none-match': owner.etag! })).status).toBe(304)
    expect(h.liveReads).toBe(1)
  })
})

describe('concurrent misses', () => {
  /** Holds the live read until released; resolves once the read has started. */
  function holdRead() {
    let release!: () => void
    h.gate = new Promise<void>(r => { release = r })
    const started = new Promise<void>(r => { h.reached = r })
    return { started, release }
  }

  test('an owner and a collaborator missing together run one read, and each gets its own view', async () => {
    const { started, release } = holdRead()
    signInAs(h as never, OWNER)
    const ownerReq = read()
    await started
    signInAs(h as never, COLLABORATOR)
    const readerReq = read()
    await new Promise(r => setTimeout(r, 5))
    release()
    const [ownerRes, readerRes] = await Promise.all([ownerReq, readerReq])
    expect(h.liveReads).toBe(1)
    expect(stepOf(await ownerRes.json()).properties.thought).toBe(THOUGHT)
    expect(stepOf(await readerRes.json()).properties).not.toHaveProperty('thought')
    // The one read is the project's: it binds the project, never a reader.
    expect(h.liveParams).toHaveLength(1)
    expect((h.liveParams[0] as { projectId: string }).projectId).toBe(SHARED_PROJECT)
    expect(mentions(h.liveParams[0], COLLABORATOR)).toBe(false)
  })

  test('a read in flight when the project is invalidated is not cached, and a later miss reads again', async () => {
    const { started, release } = holdRead()
    signInAs(h as never, OWNER)
    const before = read()
    await started
    invalidateCache(SHARED_PROJECT)
    h.gate = null
    h.reached = null
    const after = await as(OWNER)
    // The earlier read now answers an empty graph, after the later one was cached.
    h.records = []
    release()
    const early = await before
    expect(early.status).toBe(200)
    expect((await early.json()).nodes).toEqual([])
    expect(after.body!.nodes).toHaveLength(2)
    expect(h.liveReads).toBe(2)
    // The cache holds the read started after the invalidation; the earlier one never wrote back.
    const next = await as(OWNER)
    expect(h.liveReads).toBe(2)
    expect(next.body!.nodes).toHaveLength(2)
  })
})

/**
 * Freshness audit: the ETag hashed node ids, counts and triage results only, so a node a scan
 * rewrote in place (same ids, a new property and write time) answered 304, and the browser kept
 * the payload its ETag store held. The owner and a read collaborator each revalidate their view.
 */
describe('a node rewritten in place', () => {
  const at = (second: number) => new DateTime(int(2026), int(11), int(3), int(9), int(0), int(second), int(0), int(0))
  const graphWith = (severity: string, updatedAt: DateTime<Integer>) => [
    driverRecord({
      n: driverNode(1, ['AttackChain'], props({ chain_id: 'c1', name: 'chain' })),
      r: driverRel(101, 1, 2, 'HAS_STEP'),
      m: driverNode(2, ['ChainStep'], props({ chain_id: 'c1', tool_name: 'execute_curl', thought: THOUGHT, severity, updated_at: updatedAt })),
    }),
  ]

  test.each([OWNER, COLLABORATOR])('is no 304 for a browser holding the ETag from before (%s)', async (who) => {
    h.records = graphWith('high', at(1))
    const before = await as(who)
    // The next read past the server cache's TTL: the same ids and counts.
    clearCache()
    h.records = graphWith('critical', at(2))
    const after = await as(who, { 'if-none-match': before.etag! })
    expect(after.status).toBe(200)
    expect(after.etag).not.toBe(before.etag)
    expect(stepOf(after.body!).properties.severity).toBe('critical')
    // Nothing rewritten: the same ETag, a 304.
    clearCache()
    expect((await as(who, { 'if-none-match': after.etag! })).status).toBe(304)
  })
})
