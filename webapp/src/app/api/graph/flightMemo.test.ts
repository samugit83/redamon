/**
 * The single-flight memo: concurrent calls share one load, a settled value lives only for its TTL,
 * a failure is never kept, a dropped project's load never writes back, and the store is one per
 * process whatever copy of the module asks.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { flightMemo, invalidateGraphFollowers } from './flightMemo'

function deferred<T>() {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

let n = 0
const fresh = (opts: { ttlMs?: number; maxEntries?: number; followsGraph?: boolean } = {}) =>
  flightMemo<string>({ name: `test.${++n}`, ttlMs: opts.ttlMs ?? 0, maxEntries: opts.maxEntries ?? 8, followsGraph: opts.followsGraph })

beforeEach(() => vi.useRealTimers())
afterEach(() => vi.useRealTimers())

describe('single-flight', () => {
  test('concurrent calls with one key share one load', async () => {
    const memo = fresh()
    const d = deferred<string>()
    const load = vi.fn(() => d.promise)
    const a = memo.run('p1', 'k', load)
    const b = memo.run('p1', 'k', load)
    d.resolve('v')
    expect(await Promise.all([a, b])).toEqual(['v', 'v'])
    expect(load).toHaveBeenCalledTimes(1)
  })

  test('another key is another load', async () => {
    const memo = fresh()
    const load = vi.fn(async () => 'v')
    await Promise.all([memo.run('p1', 'k1', load), memo.run('p1', 'k2', load)])
    expect(load).toHaveBeenCalledTimes(2)
  })

  test('with no TTL nothing is kept once it settles', async () => {
    const memo = fresh()
    const load = vi.fn(async () => 'v')
    await memo.run('p1', 'k', load)
    await memo.run('p1', 'k', load)
    expect(load).toHaveBeenCalledTimes(2)
    expect(memo.size()).toBe(0)
  })

  test('a failure reaches every caller and is never kept', async () => {
    const memo = fresh({ ttlMs: 60_000 })
    const d = deferred<string>()
    const a = memo.run('p1', 'k', () => d.promise)
    const b = memo.run('p1', 'k', () => d.promise)
    d.reject(new Error('down'))
    await expect(a).rejects.toThrow('down')
    await expect(b).rejects.toThrow('down')
    expect(await memo.run('p1', 'k', async () => 'again')).toBe('again')
  })
})

describe('the memo', () => {
  test('a settled value is served for its TTL, then loaded again', async () => {
    const memo = fresh({ ttlMs: 1_000 })
    const load = vi.fn(async () => 'v')
    vi.useFakeTimers()
    await memo.run('p1', 'k', load)
    vi.advanceTimersByTime(900)
    await memo.run('p1', 'k', load)
    expect(load).toHaveBeenCalledTimes(1)
    vi.advanceTimersByTime(200)
    await memo.run('p1', 'k', load)
    expect(load).toHaveBeenCalledTimes(2)
  })

  test('it holds at most maxEntries, oldest first out', async () => {
    const memo = fresh({ ttlMs: 60_000, maxEntries: 2 })
    for (const k of ['a', 'b', 'c']) await memo.run('p1', k, async () => k)
    expect(memo.size()).toBe(2)
    const load = vi.fn(async () => 'a2')
    expect(await memo.run('p1', 'a', load)).toBe('a2')
    expect(load).toHaveBeenCalledTimes(1)
  })

  test('invalidate drops the project only, and a load in flight never writes back', async () => {
    const memo = fresh({ ttlMs: 60_000 })
    await memo.run('p2', 'other', async () => 'kept')
    const d = deferred<string>()
    const before = memo.run('p1', 'k', () => d.promise)
    memo.invalidate('p1')
    const after = vi.fn(async () => 'new')
    const joined = memo.run('p1', 'k', after)
    d.resolve('old')
    expect(await before).toBe('old')
    expect(await joined).toBe('new')
    expect(after).toHaveBeenCalledTimes(1)
    expect(await memo.run('p1', 'k', async () => 'unused')).toBe('new')
    expect(await memo.run('p2', 'other', async () => 'unused')).toBe('kept')
  })

  test('a graph invalidation reaches the memos that follow the graph, and only those', async () => {
    const follows = fresh({ ttlMs: 60_000, followsGraph: true })
    const ignores = fresh({ ttlMs: 60_000 })
    await follows.run('p1', 'k', async () => 'v')
    await ignores.run('p1', 'k', async () => 'v')
    invalidateGraphFollowers('p1')
    expect(follows.size()).toBe(0)
    expect(ignores.size()).toBe(1)
  })

  test('two module copies asking for one name share one store', async () => {
    const name = `test.shared.${++n}`
    const first = flightMemo<string>({ name, ttlMs: 60_000, maxEntries: 8 })
    vi.resetModules()
    const copy = await import('./flightMemo')
    expect(copy.flightMemo).not.toBe(flightMemo)
    const second = copy.flightMemo<string>({ name, ttlMs: 60_000, maxEntries: 8 })
    await first.run('p1', 'k', async () => 'from first')
    expect(await second.run('p1', 'k', async () => 'from second')).toBe('from first')
  })
})
