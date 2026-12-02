/**
 * useVisibleInterval (W2 review, finding 8): a poll that runs only while the tab is shown. Hidden, it
 * ticks nothing; shown again, it ticks at once and then every period; off or unmounted, nothing.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useVisibleInterval.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, renderHook } from '@testing-library/react'
import { useVisibleInterval } from './useVisibleInterval'

let visibility: DocumentVisibilityState
const showTab = (state: DocumentVisibilityState) => {
  visibility = state
  act(() => { document.dispatchEvent(new Event('visibilitychange')) })
}
const wait = (ms: number) => act(() => { vi.advanceTimersByTime(ms) })

beforeEach(() => {
  vi.useFakeTimers()
  visibility = 'visible'
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility)
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('useVisibleInterval', () => {
  test('ticks every period while the tab is shown', () => {
    const tick = vi.fn()
    renderHook(() => useVisibleInterval(tick, 1000, true))
    wait(3500)
    expect(tick).toHaveBeenCalledTimes(3)
  })

  test('a hidden tab ticks nothing; shown again it ticks at once, then every period', () => {
    const tick = vi.fn()
    renderHook(() => useVisibleInterval(tick, 1000, true))
    wait(1000)
    showTab('hidden')
    wait(10_000)
    expect(tick).toHaveBeenCalledTimes(1)
    showTab('visible')
    expect(tick).toHaveBeenCalledTimes(2)
    wait(1000)
    expect(tick).toHaveBeenCalledTimes(3)
  })

  test('mounted in a hidden tab: nothing until it is shown', () => {
    visibility = 'hidden'
    const tick = vi.fn()
    renderHook(() => useVisibleInterval(tick, 1000, true))
    wait(5000)
    expect(tick).not.toHaveBeenCalled()
    showTab('visible')
    expect(tick).toHaveBeenCalledTimes(1)
  })

  test('off, or unmounted, ticks nothing, shown or not', () => {
    const tick = vi.fn()
    const { rerender, unmount } = renderHook(({ on }) => useVisibleInterval(tick, 1000, on), { initialProps: { on: false } })
    wait(3000)
    showTab('hidden')
    showTab('visible')
    expect(tick).not.toHaveBeenCalled()
    rerender({ on: true })
    wait(1000)
    expect(tick).toHaveBeenCalledTimes(1)
    unmount()
    showTab('hidden')
    showTab('visible')
    wait(5000)
    expect(tick).toHaveBeenCalledTimes(1)
  })

  test('the latest closure is called without restarting the period', () => {
    const calls: number[] = []
    const { rerender } = renderHook(({ n }) => useVisibleInterval(() => calls.push(n), 1000, true), { initialProps: { n: 1 } })
    wait(600)
    rerender({ n: 2 })
    wait(400)
    expect(calls).toEqual([2])
  })
})
