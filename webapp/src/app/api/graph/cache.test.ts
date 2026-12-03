/**
 * The graph cache is bounded.
 *
 * WHY: it used to be an unbounded Map keyed by project, so N projects with large
 * graphs each pinned a full payload copy for the process lifetime -- on top of
 * the live object and its JSON string. That multiplier fed the webapp OOM this
 * work came from.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { getCached, setCached, invalidateCache, cacheStats, clearCache, loadGraph } from './cache'
import { flightMemo } from './flightMemo'

const payload = (n: number) => ({
  nodes: Array.from({ length: n }, (_, i) => ({ id: `n${i}` })),
  links: [] as { source: string; target: string }[],
})

beforeEach(() => { clearCache(); vi.useRealTimers() })
afterEach(() => { clearCache(); vi.unstubAllEnvs(); vi.useRealTimers() })

describe('bounds', () => {
  test('evicts the oldest entry past the entry limit', () => {
    for (let i = 0; i < 12; i++) setCached(`p${i}`, payload(1))
    expect(cacheStats().entries).toBeLessThanOrEqual(8)
    // p0 was first in and is long gone; the newest is still resident.
    expect(getCached('p0')).toBeNull()
    expect(getCached('p11')).not.toBeNull()
  })

  test('evicts on the ELEMENT budget even when the entry count is fine', () => {
    // Two entries, far under the 8-entry cap, but way over the element budget.
    setCached('big1', payload(150_000))
    setCached('big2', payload(150_000))
    expect(cacheStats().elements).toBeLessThanOrEqual(200_000)
    expect(cacheStats().entries).toBeLessThan(2)
  })

  test('a single oversized payload does not wedge the cache', () => {
    setCached('huge', payload(500_000))
    // It cannot fit, so it is evicted rather than pinned forever.
    expect(cacheStats().elements).toBeLessThanOrEqual(200_000)
    setCached('small', payload(1))
    expect(getCached('small')).not.toBeNull()
  })

  test('replacing a key does not double-count its elements', () => {
    setCached('p', payload(100))
    setCached('p', payload(100))
    setCached('p', payload(100))
    expect(cacheStats()).toEqual({ entries: 1, elements: 100 })
  })

  test('invalidate releases the element budget', () => {
    setCached('p', payload(1000))
    invalidateCache('p')
    expect(cacheStats()).toEqual({ entries: 0, elements: 0 })
  })

  test('LRU: reading an entry protects it from the next eviction', () => {
    for (let i = 0; i < 8; i++) setCached(`p${i}`, payload(1))
    getCached('p0')                       // touch the oldest
    setCached('p8', payload(1))           // forces one eviction
    expect(getCached('p0')).not.toBeNull() // survived because it was touched
    expect(getCached('p1')).toBeNull()     // the new oldest went instead
  })
})

describe('correctness', () => {
  test('a hit returns the same payload that was stored', () => {
    const p = payload(3)
    setCached('p', p)
    expect(getCached('p')!.data).toEqual(p)
  })

  test('truncation info round-trips, so a hit reports the same "N of M" as a miss', () => {
    const info = { truncated: true, totalNodes: 900, totalLinks: 5, returnedNodes: 10, returnedLinks: 2, limit: 10 }
    setCached('p', payload(10), info)
    expect(getCached('p')!.info).toEqual(info)
  })

  test('entries expire after the TTL and release their budget', () => {
    setCached('p', payload(5))
    vi.useFakeTimers()
    vi.advanceTimersByTime(11_000)
    expect(getCached('p')).toBeNull()
    expect(cacheStats()).toEqual({ entries: 0, elements: 0 })
  })

  test('a miss on an unknown key is null, not a throw', () => {
    expect(getCached('never-seen')).toBeNull()
  })

  test('invalidating an absent key is a no-op', () => {
    expect(() => invalidateCache('absent')).not.toThrow()
    expect(cacheStats()).toEqual({ entries: 0, elements: 0 })
  })
})

describe('the ETag', () => {
  const graph = (props: Record<string, unknown>) => ({
    nodes: [{ id: 'f1', type: 'Vulnerability', properties: { severity: 'high', ...props } }, { id: 'n2' }],
    links: [] as { source: string; target: string }[],
  })

  test('the same graph gives the same ETag', () => {
    expect(setCached('p', graph({ triage_tier_rule: 'proven' })))
      .toBe(setCached('p', graph({ triage_tier_rule: 'proven' })))
  })

  // A triage run or a verdict adds no node and no link, so a structural ETag
  // answered the browser's revalidation with a 304, and the node drawer kept
  // showing the disposition from before the run, even after a reload.
  test.each([
    ['triage_tier_rule', 'proven'],
    ['triage_state', 'gone'],
    ['triage_status', 'confirmed'],
    ['triage_source', 'human'],
    // A rescore can move the stored blocker (a gate a new run measured) and
    // leave the tier rule as it was.
    ['triage_disposition', 'reportable'],
    ['triage_blocker', 'shared edge'],
  ])('a change to %s changes it', (key, value) => {
    expect(setCached('p', graph({}))).not.toBe(setCached('p', graph({ [key]: value })))
  })

  test('two triage values cannot cancel out by swapping fields', () => {
    expect(setCached('p', graph({ triage_status: 'confirmed', triage_source: 'human' })))
      .not.toBe(setCached('p', graph({ triage_status: 'human', triage_source: 'confirmed' })))
  })

  // Freshness audit: the same ids and counts answered 304 to a node whose properties a scan
  // rewrote, and the client's ETag store served the old payload. Every graph writer stamps a
  // write time, so it is in the hash.
  test('a node rewritten in place (a property and its updated_at) changes it', () => {
    expect(setCached('p', graph({ severity: 'high', updated_at: '2026-10-01T10:00:00Z' })))
      .not.toBe(setCached('p', graph({ severity: 'critical', updated_at: '2026-10-02T10:00:00Z' })))
  })

  test('the write time is read as the graph tables read it: last_seen, then created_at, without updated_at', () => {
    expect(setCached('p', graph({ last_seen: '2026-10-01' }))).not.toBe(setCached('p', graph({ last_seen: '2026-10-02' })))
    expect(setCached('p', graph({ created_at: '2026-10-01' }))).not.toBe(setCached('p', graph({ created_at: '2026-10-02' })))
    // updated_at wins when present: a later last_seen beside an unchanged updated_at is not read.
    expect(setCached('p', graph({ updated_at: '2026-10-01', last_seen: '2026-10-01' })))
      .toBe(setCached('p', graph({ updated_at: '2026-10-01', last_seen: '2026-10-05' })))
  })

  test('a Cypher temporal, as the driver answers it, is hashed by its fields', () => {
    const int = (low: number) => ({ low, high: 0 })
    const at = (second: number) => ({
      year: int(2026), month: int(10), day: int(1), hour: int(10), minute: int(0), second: int(second),
      nanosecond: int(0), timeZoneOffsetSeconds: int(0),
    })
    expect(setCached('p', graph({ updated_at: at(1) }))).toBe(setCached('p', graph({ updated_at: at(1) })))
    expect(setCached('p', graph({ updated_at: at(1) }))).not.toBe(setCached('p', graph({ updated_at: at(2) })))
  })

  test('a link rewired between the same nodes changes it, as does its type', () => {
    const nodes = [{ id: 'a' }, { id: 'b' }, { id: 'c' }]
    const etag = (links: { source: string; target: string; type: string }[]) => setCached('p', { nodes, links })
    const before = etag([{ source: 'a', target: 'b', type: 'HAS_PORT' }])
    expect(etag([{ source: 'a', target: 'b', type: 'HAS_PORT' }])).toBe(before)
    expect(etag([{ source: 'a', target: 'c', type: 'HAS_PORT' }])).not.toBe(before)
    expect(etag([{ source: 'a', target: 'b', type: 'HAS_SERVICE' }])).not.toBe(before)
  })

  test('a property changed with no new write time keeps it, unless the webapp wrote it (an invalidation)', () => {
    const before = setCached('p', graph({ ip_hostname_reason: 'scanned' }))
    expect(setCached('p', graph({ ip_hostname_reason: 'out_of_policy' }))).toBe(before)
    invalidateCache('p')
    expect(setCached('p', graph({ ip_hostname_reason: 'out_of_policy' }))).not.toBe(before)
  })
})

describe('loadGraph: concurrent misses share one read', () => {
  function held() {
    let release!: () => void
    const gate = new Promise<void>(r => { release = r })
    return { gate, release }
  }

  test('two misses of one project run one read; its result is cached', async () => {
    const { gate, release } = held()
    const read = vi.fn(async () => { await gate; return { data: payload(3) } })
    const a = loadGraph('p', read)
    const b = loadGraph('p', read)
    release()
    const [ea, eb] = await Promise.all([a, b])
    expect(read).toHaveBeenCalledTimes(1)
    expect(ea).toBe(eb)
    expect(getCached('p')!.etag).toBe(ea.etag)
  })

  test('another project is another read', async () => {
    const read = vi.fn(async () => ({ data: payload(1) }))
    await Promise.all([loadGraph('p1', read), loadGraph('p2', read)])
    expect(read).toHaveBeenCalledTimes(2)
  })

  test('a failed read reaches every caller, is not cached, and the next miss reads again', async () => {
    const { gate, release } = held()
    const failing = vi.fn(async () => { await gate; throw new Error('down') })
    const a = loadGraph('p', failing)
    const b = loadGraph('p', failing)
    release()
    await expect(a).rejects.toThrow('down')
    await expect(b).rejects.toThrow('down')
    expect(getCached('p')).toBeNull()
    const ok = vi.fn(async () => ({ data: payload(1) }))
    await loadGraph('p', ok)
    expect(ok).toHaveBeenCalledTimes(1)
  })

  test('a read that throws at once does not stay in flight', async () => {
    const boom = () => { throw new Error('sync') }
    await expect(loadGraph('p', boom as never)).rejects.toThrow('sync')
    const ok = vi.fn(async () => ({ data: payload(1) }))
    await loadGraph('p', ok)
    expect(ok).toHaveBeenCalledTimes(1)
  })

  test('a read in flight when the project is invalidated answers its callers but is never cached nor joined', async () => {
    const { gate, release } = held()
    const old = loadGraph('p', async () => { await gate; return { data: payload(5) } })
    invalidateCache('p')
    const fresh = vi.fn(async () => ({ data: payload(2) }))
    const now = await loadGraph('p', fresh)
    expect(fresh).toHaveBeenCalledTimes(1)
    release()
    expect((await old).data.nodes).toHaveLength(5)
    expect(getCached('p')!.etag).toBe(now.etag)
    expect(getCached('p')!.data.nodes).toHaveLength(2)
  })

  test('a read that started before an invalidation keeps the ETag of before, even for the same body', async () => {
    const { gate, release } = held()
    const before = loadGraph('p', async () => { await gate; return { data: payload(3) } })
    invalidateCache('p')
    release()
    const after = await loadGraph('p', async () => ({ data: payload(3) }))
    expect((await before).etag).not.toBe(after.etag)
  })

  test('truncation info is kept with the read', async () => {
    const info = { truncated: true, totalNodes: 9, totalLinks: 0, returnedNodes: 1, returnedLinks: 0, limit: 1 }
    const entry = await loadGraph('p', async () => ({ data: payload(1), info }))
    expect(entry.info).toEqual(info)
    expect(getCached('p')!.info).toEqual(info)
  })
})

describe('one cache per process', () => {
  test('another copy of the module (another route bundle) reads and invalidates the same cache', async () => {
    setCached('p', payload(2))
    vi.resetModules()
    const copy = await import('./cache')
    expect(copy.getCached).not.toBe(getCached)
    expect(copy.getCached('p')).not.toBeNull()
    copy.invalidateCache('p')
    expect(getCached('p')).toBeNull()
  })

  test("invalidating a project drops it from the memos that follow the graph", async () => {
    const memo = flightMemo<string>({ name: 'test.cache.follower', ttlMs: 60_000, maxEntries: 4, followsGraph: true })
    await memo.run('p', 'k', async () => 'v')
    invalidateCache('p')
    expect(memo.size()).toBe(0)
    memo.clear()
  })
})
