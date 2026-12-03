/**
 * P1-14: the /graph reads that nothing on first paint needs wait for the graph
 * read's answer, and never longer than the cap.
 *
 * Run: npx vitest run src/app/graph/hooks/useAfterGraph.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { useAfterGraph, AFTER_GRAPH_MAX_WAIT_MS } from './useAfterGraph'

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { cleanup(); vi.useRealTimers() })

/** Mirrors the page: settle() runs in render with whether the graph has answered. */
function mount(answered: boolean) {
  return renderHook(({ a }: { a: boolean }) => {
    const gate = useAfterGraph()
    gate.settle(a)
    return gate.ready
  }, { initialProps: { a: answered } })
}

describe('useAfterGraph', () => {
  test('holds back until the graph answers, then lets the reads go', () => {
    const { result, rerender } = mount(false)
    expect(result.current).toBe(false)
    rerender({ a: true })
    expect(result.current).toBe(true)
  })

  test('stays open once open: a later graph refetch holds nothing back', () => {
    const { result, rerender } = mount(true)
    expect(result.current).toBe(true)
    rerender({ a: false })
    expect(result.current).toBe(true)
  })

  test('a graph that never answers releases them after the cap', () => {
    const { result } = mount(false)
    act(() => { vi.advanceTimersByTime(AFTER_GRAPH_MAX_WAIT_MS - 1) })
    expect(result.current).toBe(false)
    act(() => { vi.advanceTimersByTime(1) })
    expect(result.current).toBe(true)
  })
})
