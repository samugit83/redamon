/**
 * The stream buffer: the cap and its earlier store, one render per animation frame, the newest
 * items always kept, no render while hidden or paused, and clear / reset releasing a session.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import {
  StreamRing,
  StreamBuffer,
  useStreamBuffer,
  useStreamBufferView,
  DEFAULT_STREAM_CAP,
  type StreamBufferOptions,
} from './streamBuffer'

const range = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => from + i)

// Frames run only when a test says so, so "one render per frame" is observable.
let frames = new Map<number, FrameRequestCallback>()
let nextFrameId = 0
let visibility: DocumentVisibilityState = 'visible'

function runFrame() {
  const pending = [...frames.values()]
  frames = new Map()
  act(() => { for (const cb of pending) cb(performance.now()) })
}

function setVisibility(state: DocumentVisibilityState) {
  visibility = state
  act(() => { document.dispatchEvent(new Event('visibilitychange')) })
}

beforeEach(() => {
  frames = new Map()
  nextFrameId = 0
  visibility = 'visible'
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
    const id = ++nextFrameId
    frames.set(id, cb)
    return id
  })
  vi.stubGlobal('cancelAnimationFrame', (id: number) => { frames.delete(id) })
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  delete (document as unknown as { visibilityState?: unknown }).visibilityState
})

function renderCounted<T>(initial: StreamBufferOptions = {}) {
  const counter = { renders: 0, seen: [] as (readonly T[])[] }
  const hook = renderHook((options: StreamBufferOptions) => {
    counter.renders++
    const handle = useStreamBuffer<T>(options)
    counter.seen.push(handle.items)
    return handle
  }, { initialProps: initial })
  return { ...hook, counter }
}

describe('StreamRing', () => {
  test('the cap keeps the newest items live, moves the rest to the earlier store, and counts what falls out of both', () => {
    const ring = new StreamRing<number>(5, 4)
    ring.pushMany(range(1, 12))
    expect(ring.items()).toEqual([8, 9, 10, 11, 12])
    expect(ring.earlierCount).toBe(4)
    expect(ring.droppedCount).toBe(3)
    expect(ring.earlier(10)).toEqual([4, 5, 6, 7])
  })

  test('the newest items are never dropped, however much more than both caps arrives at once', () => {
    const ring = new StreamRing<number>(100, 50)
    ring.pushMany(range(1, 10_000))
    expect(ring.items()).toEqual(range(9_901, 10_000))
    expect(ring.earlier(1_000)).toEqual(range(9_851, 9_900))
    expect(ring.droppedCount).toBe(9_850)
  })

  test('earlier reads back in order, relative to a past eviction count', () => {
    const ring = new StreamRing<number>(3, 100)
    ring.pushMany(range(1, 10))
    expect(ring.earlier(3)).toEqual([5, 6, 7])
    const evictedAtFlush = ring.evicted
    ring.pushMany([11, 12])
    // What preceded the rendered items[0] (8), not the current one (10).
    expect(ring.earlier(3, evictedAtFlush)).toEqual([5, 6, 7])
    expect(ring.earlier(3)).toEqual([7, 8, 9])
    expect(ring.earlier(0)).toEqual([])
  })

  test('an earlier cap of 0 keeps only a count', () => {
    const ring = new StreamRing<number>(2, 0)
    ring.pushMany(range(1, 5))
    expect(ring.items()).toEqual([4, 5])
    expect(ring.earlierCount).toBe(0)
    expect(ring.droppedCount).toBe(3)
    expect(ring.earlier(10)).toEqual([])
  })

  test('updateLatest changes the newest match only, and reports when nothing changed', () => {
    type Entry = { kind: 'tool' | 'text'; text: string }
    const ring = new StreamRing<Entry>(3, 10)
    ring.pushMany([
      { kind: 'tool', text: 'old' },
      { kind: 'tool', text: 'a' },
      { kind: 'text', text: 'b' },
      { kind: 'text', text: 'c' },
    ])
    expect(ring.updateLatest(e => ({ ...e, text: e.text + '+' }))).toBe(true)
    expect(ring.updateLatest(e => ({ ...e, text: e.text + '!' }), e => e.kind === 'tool')).toBe(true)
    expect(ring.items().map(e => e.text)).toEqual(['a!', 'b', 'c+'])
    // Same object back: no change. An evicted item is out of reach.
    expect(ring.updateLatest(e => e)).toBe(false)
    expect(ring.updateLatest(e => ({ ...e }), e => e.text === 'old')).toBe(false)
    expect(new StreamRing<Entry>(3).updateLatest(e => ({ ...e }))).toBe(false)
  })

  test('transform rewrites the live window, evicts what passes the cap, and spots a no-op', () => {
    const ring = new StreamRing<number>(4, 10)
    ring.pushMany([1, 2, 3])
    expect(ring.transform(items => items)).toBe(false)
    expect(ring.transform(items => [...items.map(n => n * 10), 40, 50, 60])).toBe(true)
    expect(ring.items()).toEqual([30, 40, 50, 60])
    expect(ring.earlier(10)).toEqual([10, 20])
    expect(ring.transform(items => items.filter(n => n > 40))).toBe(true)
    expect(ring.items()).toEqual([50, 60])
  })

  test('retained is the earlier store, then the live window, oldest first', () => {
    const ring = new StreamRing<number>(3, 4)
    ring.pushMany(range(1, 9))
    expect(ring.retained()).toEqual(range(3, 9))
  })

  test('rebuild before any eviction is a transform: same positions, the overflow evicted once', () => {
    const ring = new StreamRing<number>(4, 10)
    ring.pushMany([1, 2, 3])
    expect(ring.rebuild(items => items)).toBe('unchanged')
    expect(ring.rebuild(items => [...items, 4, 5])).toBe('transformed')
    expect(ring.items()).toEqual([2, 3, 4, 5])
    expect(ring.earlier(10)).toEqual([1])
  })

  test('rebuild after evictions gets every kept item and leaves only its answer, never a second copy', () => {
    const ring = new StreamRing<number>(4, 6)
    ring.pushMany(range(1, 12))
    expect(ring.droppedCount).toBe(2)
    let seen: number[] = []
    // A whole timeline read again, longer than the window: a transform of the window alone would
    // evict 1..8 on top of the 3..8 the earlier store already holds.
    expect(ring.rebuild(items => { seen = items; return [...range(1, 12), 13] })).toBe('rebuilt')
    expect(seen).toEqual(range(3, 12))
    expect(ring.retained()).toEqual(range(4, 13))
    expect(ring.items()).toEqual(range(10, 13))
    expect(ring.earlierCount).toBe(6)
    expect(ring.droppedCount).toBe(3)
    expect(ring.evicted).toBe(9)
  })

  test('the tally sums every evicted item, kept or dropped, never a live one, until a clear', () => {
    const ring = new StreamRing<number>(3, 2, n => [n, 1])
    expect(ring.evictedTally).toEqual([])
    ring.pushMany(range(1, 10))
    // 1..5 dropped, 6..7 earlier, 8..10 live.
    expect(ring.evictedTally).toEqual([28, 7])
    ring.transform(items => [...items, 11])
    expect(ring.evictedTally).toEqual([36, 8])
    ring.clear()
    expect(ring.evictedTally).toEqual([])
    expect(new StreamRing<number>(1, 0).evictedTally).toEqual([])
  })

  test('clear releases every item', () => {
    const ring = new StreamRing<number>(2, 2)
    ring.pushMany(range(1, 10))
    ring.clear()
    expect(ring.items()).toEqual([])
    expect(ring.earlierCount).toBe(0)
    expect(ring.droppedCount).toBe(0)
    expect(ring.earlier(10)).toEqual([])
    ring.push(11)
    expect(ring.items()).toEqual([11])
  })

  test('it wraps around many times and keeps order', () => {
    const ring = new StreamRing<number>(7, 5)
    for (let i = 1; i <= 1_003; i++) ring.push(i)
    expect(ring.items()).toEqual(range(997, 1_003))
    expect(ring.earlier(5)).toEqual(range(992, 996))
  })
})

describe('useStreamBuffer', () => {
  test('many pushes in one frame make one flush and one render, with one copy of the window', () => {
    const copies = vi.spyOn(StreamRing.prototype, 'items')
    const { result, counter } = renderCounted<number>()
    const before = counter.renders

    for (let i = 0; i < 1_000; i++) result.current.push(i)
    result.current.pushMany(range(1_000, 1_999))
    expect(counter.renders).toBe(before)
    expect(frames.size).toBe(1)

    runFrame()
    expect(counter.renders).toBe(before + 1)
    expect(copies).toHaveBeenCalledTimes(1)
    expect(result.current.items).toEqual(range(0, 1_999))
  })

  test('a rendered array is never changed by later pushes', () => {
    const { result } = renderCounted<number>()
    result.current.pushMany([1, 2, 3])
    runFrame()
    const rendered = result.current.items
    result.current.push(4)
    result.current.updateLatest(n => n * 100)
    runFrame()
    expect(rendered).toEqual([1, 2, 3])
    expect(result.current.items).toEqual([1, 2, 3, 400])
  })

  test('the cap holds through the hook and the newest item is always rendered', () => {
    const { result } = renderCounted<number>({ cap: 100 })
    for (let i = 0; i < 250; i++) result.current.push(i)
    runFrame()
    expect(result.current.items).toHaveLength(100)
    expect(result.current.items.at(-1)).toBe(249)
    expect(result.current.items[0]).toBe(150)
    expect(result.current.earlierCount).toBe(150)
    expect(result.current.droppedCount).toBe(0)
  })

  test('the default cap is about 5,000', () => {
    const { result } = renderCounted<number>()
    result.current.pushMany(range(1, DEFAULT_STREAM_CAP + 10))
    runFrame()
    expect(result.current.items).toHaveLength(DEFAULT_STREAM_CAP)
    expect(result.current.earlierCount).toBe(10)
  })

  test('loadEarlier returns the evicted items in order, before the rendered items[0]', () => {
    const { result } = renderCounted<number>({ cap: 3 })
    result.current.pushMany(range(1, 10))
    runFrame()
    expect(result.current.items).toEqual([8, 9, 10])
    expect(result.current.loadEarlier(3)).toEqual([5, 6, 7])
    expect(result.current.loadEarlier(100)).toEqual(range(1, 7))

    // Pushed, not yet flushed: the earlier view still joins the rendered items.
    result.current.pushMany([11, 12])
    expect(result.current.loadEarlier(2)).toEqual([6, 7])
    runFrame()
    expect(result.current.items).toEqual([10, 11, 12])
    expect(result.current.loadEarlier(2)).toEqual([8, 9])
  })

  test('nothing renders while the document is hidden; it flushes when visible again', () => {
    const { result, counter } = renderCounted<number>()
    setVisibility('hidden')
    const before = counter.renders
    result.current.pushMany([1, 2, 3])
    runFrame()
    expect(counter.renders).toBe(before)

    setVisibility('visible')
    expect(counter.renders).toBe(before + 1)
    expect(result.current.items).toEqual([1, 2, 3])
  })

  test('a frame already scheduled when the document hides does not render', () => {
    const { result, counter } = renderCounted<number>()
    result.current.push(1)
    expect(frames.size).toBe(1)
    const before = counter.renders
    visibility = 'hidden'
    runFrame()
    expect(counter.renders).toBe(before)
    setVisibility('visible')
    expect(result.current.items).toEqual([1])
  })

  test('paused renders nothing, and unpausing shows the current items in the same commit', () => {
    const { result, counter, rerender } = renderCounted<number>({ paused: true })
    const before = counter.renders
    result.current.pushMany([1, 2])
    runFrame()
    expect(counter.renders).toBe(before)
    expect(frames.size).toBe(0)

    rerender({ paused: false })
    expect(result.current.items).toEqual([1, 2])
  })

  test('a clear and a replay in one frame render once, with the replay only', () => {
    const { result, counter } = renderCounted<number>()
    result.current.pushMany([1, 2, 3])
    runFrame()
    const before = counter.renders
    result.current.clear()
    result.current.pushMany([1, 2])
    runFrame()
    expect(counter.renders).toBe(before + 1)
    expect(counter.seen.slice(before)).toEqual([[1, 2]])
    expect(result.current.items).toEqual([1, 2])
  })

  test('a rebuild past the cap renders once, as a replace: a stale loadEarlier reads nothing', () => {
    const { result, counter } = renderCounted<number>({ cap: 3, earlierCap: 5 })
    result.current.pushMany(range(1, 6))
    runFrame()
    const stale = result.current.loadEarlier
    const before = counter.renders
    expect(result.current.rebuild(items => [...items, 7, 8])).toBe(true)
    expect(stale(10)).toEqual([])
    runFrame()
    expect(counter.renders).toBe(before + 1)
    expect(result.current.items).toEqual([6, 7, 8])
    expect(result.current.loadEarlier(10)).toEqual([1, 2, 3, 4, 5])
    expect(result.current.rebuild(items => items)).toBe(false)
  })

  test('the view publishes the tally of what left the window with the items of the same flush', () => {
    const { result } = renderCounted<number>({ cap: 2, earlierCap: 1, tally: (n: number) => [n] } as StreamBufferOptions)
    expect(result.current.evictedTally).toEqual([])
    result.current.pushMany([1, 2, 3, 4])
    expect(result.current.evictedTally).toEqual([])
    runFrame()
    expect(result.current.items).toEqual([3, 4])
    expect(result.current.evictedTally).toEqual([3])
  })

  test('clear releases the items, the earlier store included', () => {
    const { result } = renderCounted<number>({ cap: 2 })
    result.current.pushMany(range(1, 6))
    runFrame()
    const staleLoadEarlier = result.current.loadEarlier
    result.current.clear()
    expect(staleLoadEarlier(10)).toEqual([])
    runFrame()
    expect(result.current.items).toEqual([])
    expect(result.current.earlierCount).toBe(0)
    expect(result.current.loadEarlier(10)).toEqual([])
  })

  test('a clear while hidden publishes the empty list at once', () => {
    const { result } = renderCounted<number>()
    result.current.pushMany([1, 2, 3])
    runFrame()
    setVisibility('hidden')
    act(() => { result.current.clear() })
    expect(result.current.items).toEqual([])
  })

  test('a new resetKey renders no items of the previous key, even in its first render', () => {
    const { result, counter, rerender } = renderCounted<string>({ resetKey: 'project-a', cap: 2 })
    result.current.pushMany(['a1', 'a2', 'a3'])
    runFrame()
    const loadEarlierA = result.current.loadEarlier
    expect(loadEarlierA(5)).toEqual(['a1'])

    const firstRender = counter.seen.length
    rerender({ resetKey: 'project-b', cap: 2 })
    expect(counter.seen.slice(firstRender).every(items => items.length === 0)).toBe(true)
    expect(loadEarlierA(5)).toEqual([])

    result.current.push('b1')
    runFrame()
    expect(result.current.items).toEqual(['b1'])
    expect(result.current.earlierCount).toBe(0)
  })

  test('an unchanged resetKey keeps the items', () => {
    const { result, rerender } = renderCounted<number>({ resetKey: 'p' })
    result.current.push(1)
    runFrame()
    rerender({ resetKey: 'p' })
    expect(result.current.items).toEqual([1])
  })

  test('the methods are stable across flushes', () => {
    const { result } = renderCounted<number>()
    const { push, pushMany, updateLatest, transform, clear, buffer } = result.current
    result.current.push(1)
    runFrame()
    expect(result.current.push).toBe(push)
    expect(result.current.pushMany).toBe(pushMany)
    expect(result.current.updateLatest).toBe(updateLatest)
    expect(result.current.transform).toBe(transform)
    expect(result.current.clear).toBe(clear)
    expect(result.current.buffer).toBe(buffer)
  })

  test('an unmounted buffer schedules no frame', () => {
    const { result, unmount } = renderCounted<number>()
    unmount()
    result.current.push(1)
    expect(frames.size).toBe(0)
  })
})

describe('useStreamBufferView', () => {
  test('the component that pushes does not re-render; the view does, once per frame', () => {
    const buffer = new StreamBuffer<number>({ cap: 10 })
    let producerRenders = 0
    renderHook(() => { producerRenders++; return buffer })
    let viewRenders = 0
    const view = renderHook(() => { viewRenders++; return useStreamBufferView(buffer) })
    const producerBefore = producerRenders
    const viewBefore = viewRenders

    buffer.pushMany(range(1, 50))
    runFrame()
    expect(producerRenders).toBe(producerBefore)
    expect(viewRenders).toBe(viewBefore + 1)
    expect(view.result.current.items).toEqual(range(41, 50))
    expect(view.result.current.loadEarlier(3)).toEqual([38, 39, 40])
  })
})
