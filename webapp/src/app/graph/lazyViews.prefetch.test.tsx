/**
 * R2: the views' chunks are fetched once the graph has answered and the page first goes idle, one
 * at a time, so a tab's first open finds its chunk cached and draws without a fallback.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/lazyViews.prefetch.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { usePrefetchViewsWhenIdle } from './lazyViews'

let idle: Array<{ run: () => void; live: boolean }>
const liveIdle = () => idle.filter((e) => e.live)

/** A list of chunk loaders whose loads the test answers one by one. */
function chunks(n: number) {
  const asked: number[] = []
  const pending: Array<{ ok: () => void; fail: () => void }> = []
  const list = Array.from({ length: n }, (_, i) => () => {
    asked.push(i)
    return new Promise<void>((resolve, reject) => { pending.push({ ok: resolve, fail: () => reject(new Error('chunk failed')) }) })
  })
  /** Answers the load in flight (in order) and lets the warm-up move on. */
  const answer = async (how: 'ok' | 'fail' = 'ok') => {
    await act(async () => { pending.shift()![how]() })
  }
  return { list, asked, answer }
}

async function runIdle() {
  const due = liveIdle()
  expect(due).toHaveLength(1)
  due[0].live = false
  await act(async () => { due[0].run() })
}

beforeEach(() => {
  idle = []
  vi.stubGlobal('requestIdleCallback', (run: () => void) => idle.push({ run, live: true }))
  vi.stubGlobal('cancelIdleCallback', (id: number) => { idle[id - 1].live = false })
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('usePrefetchViewsWhenIdle', () => {
  test('asks for nothing before the graph has answered', () => {
    const { list, asked } = chunks(3)
    renderHook(() => usePrefetchViewsWhenIdle(false, list))
    expect(idle).toHaveLength(0)
    expect(asked).toEqual([])
  })

  test('waits for one idle moment, then fetches every chunk in order, one in flight at a time', async () => {
    const { list, asked, answer } = chunks(3)
    renderHook(() => usePrefetchViewsWhenIdle(true, list))
    expect(asked).toEqual([])
    await runIdle()
    expect(asked).toEqual([0])
    await answer()
    expect(asked).toEqual([0, 1])
    await answer()
    await answer()
    expect(asked).toEqual([0, 1, 2])
    // The 3D layout leaves few idle moments: the chunks after the first do not wait for one each.
    expect(idle).toHaveLength(1)
  })

  test('a chunk that fails is skipped, the rest still load', async () => {
    const { list, asked, answer } = chunks(3)
    renderHook(() => usePrefetchViewsWhenIdle(true, list))
    await runIdle()
    await answer('fail')
    await answer()
    expect(asked).toEqual([0, 1, 2])
  })

  test('leaving the page stops the warm-up; a list warmed in full is not fetched again', async () => {
    const { list, asked, answer } = chunks(2)
    const before = renderHook(() => usePrefetchViewsWhenIdle(true, list))
    before.unmount()
    expect(liveIdle()).toHaveLength(0)

    const first = renderHook(() => usePrefetchViewsWhenIdle(true, list))
    await runIdle()
    first.unmount()
    await answer()
    expect(asked).toEqual([0])

    const second = renderHook(() => usePrefetchViewsWhenIdle(true, list))
    await runIdle()
    await answer()
    await answer()
    expect(asked).toEqual([0, 0, 1])
    second.unmount()

    renderHook(() => usePrefetchViewsWhenIdle(true, list))
    expect(liveIdle()).toHaveLength(0)
    expect(asked).toEqual([0, 0, 1])
  })
})
