/**
 * The graph page's tunnel indicator (W2 review, finding 8): one query on `userKeys.tunnelStatus`,
 * asked every TUNNEL_POLL_MS once the graph answered, never while the tab is hidden, and at once
 * when the tab is shown again. A failed read keeps the last answer.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/hooks/useTunnelStatus.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup } from '@testing-library/react'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { TUNNEL_POLL_MS, useTunnelStatus } from './useTunnelStatus'

const UP = { ngrok: { active: true, status: 'online' }, chisel: { active: false, status: 'off' } }

let reads: number
let visibility: DocumentVisibilityState
// A browser's visibilitychange bubbles to window, where React Query's focus manager listens.
const showTab = (state: DocumentVisibilityState) => {
  visibility = state
  act(() => { document.dispatchEvent(new Event('visibilitychange', { bubbles: true })) })
}
const flush = () => act(async () => { await vi.advanceTimersByTimeAsync(0) })
const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

beforeEach(() => {
  vi.useFakeTimers()
  reads = 0
  visibility = 'visible'
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility)
  vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: RequestInit) => {
    expect(String(url)).toBe('/api/agent/tunnel-status')
    expect(init?.signal).toBeInstanceOf(AbortSignal)
    reads += 1
    return new Response(JSON.stringify(UP), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('useTunnelStatus', () => {
  test('nothing is asked before the graph answered', async () => {
    renderHook(() => useTunnelStatus('u1', false))
    await wait(TUNNEL_POLL_MS * 2)
    expect(reads).toBe(0)
  })

  test('asked at once, then every period while the tab is shown', async () => {
    const { result } = renderHook(() => useTunnelStatus('u1', true))
    await flush()
    expect(reads).toBe(1)
    expect(result.current).toEqual(UP)
    await wait(TUNNEL_POLL_MS)
    expect(reads).toBe(2)
    await wait(TUNNEL_POLL_MS)
    expect(reads).toBe(3)
  })

  test('a hidden tab asks nothing, and asks at once when shown again', async () => {
    renderHook(() => useTunnelStatus('u1', true))
    await flush()
    expect(reads).toBe(1)
    showTab('hidden')
    await wait(TUNNEL_POLL_MS * 5)
    expect(reads).toBe(1)
    showTab('visible')
    await flush()
    expect(reads).toBe(2)
  })

  test('a failed read keeps the last answer', async () => {
    const { result } = renderHook(() => useTunnelStatus('u1', true))
    await flush()
    vi.mocked(fetch).mockImplementation(async () => { reads += 1; return new Response('{}', { status: 503 }) })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    await wait(TUNNEL_POLL_MS)
    expect(reads).toBeGreaterThan(1)
    expect(result.current).toEqual(UP)
  })
})
