/**
 * useActiveSessions: the sessions panel learns why it is stale (G-15, G-27, G-28).
 *
 * A failed poll kept "HTTP 502" in an `error` nobody rendered; a failed kill
 * left the row hidden from every later poll while the session lived on; a
 * failed command printed "[ERROR] HTTP 502" and dropped the route's reason.
 *
 * Run: npx vitest run src/hooks/useActiveSessions.test.tsx
 */
import { describe, test, expect, vi, beforeAll, afterAll, beforeEach, afterEach } from 'vitest'
import { renderHook, act, waitFor, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider, notifyManager } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { ApiError } from '@/lib/apiError'
import { SESSIONS_IDLE_POLL_MS, invalidateAgentSessions, useActiveSessions } from './useActiveSessions'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const LIVE = { sessions: [{ id: 7, type: 'shell' }], jobs: [{ id: 3, name: 'handler' }], non_msf_sessions: [], agent_busy: false }
let answer: (url: string, init?: RequestInit) => Response | Promise<Response>


// The cache tells its readers on its next tick; here at once, so a check right after an awaited act
// reads what the cache holds (the hook keeps no copy of its own).
beforeAll(() => notifyManager.setScheduler((cb) => cb()))
afterAll(() => notifyManager.setScheduler((cb) => setTimeout(cb, 0)))
beforeEach(() => {
  answer = () => json(200, LIVE)
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => answer(url, init)))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

/** A query client of its own per hook, so no read is shared between tests; reads are not retried. */
function withQueries(outer?: (props: { children: ReactNode }) => ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{outer ? outer({ children }) : children}</QueryClientProvider>
  )
}

async function mounted() {
  const hook = renderHook(() => useActiveSessions({ enabled: true }), { wrapper: withQueries() })
  await waitFor(() => expect(hook.result.current.sessions).toHaveLength(1))
  return hook
}

describe('useActiveSessions failures', () => {
  test('an unreachable agent is the error, with its code and status', async () => {
    answer = () => json(503, { error: 'Failed to fetch sessions', code: 'agent_unreachable', cause: 'ECONNREFUSED' })
    const { result } = renderHook(() => useActiveSessions({ enabled: true }), { wrapper: withQueries() })
    await waitFor(() => expect(result.current.error).toBe('Failed to fetch sessions (agent_unreachable · HTTP 503)'))
  })

  test('a refused kill brings the row back and rejects with the cause', async () => {
    const { result } = await mounted()
    answer = (url) => url.includes('/kill')
      ? json(502, { error: 'Failed to kill session', code: 'agent_error', upstreamStatus: 500 })
      : json(200, LIVE)
    let caught: unknown
    await act(async () => {
      try { await result.current.killSession(7) } catch (err) { caught = err }
    })
    expect(caught).toBeInstanceOf(ApiError)
    expect((caught as ApiError).message).toBe('Failed to kill session (agent_error · HTTP 502 · upstream HTTP 500)')
    expect(result.current.sessions.map(s => s.id)).toEqual([7])
  })

  test('a job kill that got no answer brings the job back', async () => {
    const { result } = await mounted()
    answer = (url) => {
      if (url.includes('/kill')) throw new TypeError('Failed to fetch')
      return json(200, LIVE)
    }
    let caught: unknown
    await act(async () => {
      try { await result.current.killJob(3) } catch (err) { caught = err }
    })
    expect((caught as ApiError).code).toBe('network_error')
    expect(result.current.jobs.map(j => j.id)).toEqual([3])
  })

  test('a kill that worked stays removed and resolves', async () => {
    const { result } = await mounted()
    answer = (url) => url.includes('/kill') ? json(200, { ok: true }) : json(200, LIVE)
    await act(async () => { await result.current.killSession(7) })
    expect(result.current.sessions).toHaveLength(0)
  })

  test("a failed command prints the route's reason", async () => {
    const { result } = await mounted()
    answer = () => json(502, { error: 'Failed to interact with session', code: 'agent_error', upstreamStatus: 504 })
    let out: { output?: string } = {}
    await act(async () => { out = await result.current.interactWithSession(7, 'id') })
    // A 504 behind the 502: nobody answered in time, so the command may still be running (S16b).
    expect(out.output).toBe('[ERROR] No answer in time: the command may still be running in the session; check before sending it again (agent_error · HTTP 502 · upstream HTTP 504)')
  })
})

describe('one sessions query per viewer (SESS-1, the agent sessions family)', () => {
  const sessionReads = () => vi.mocked(fetch).mock.calls.filter(([url]) => String(url) === '/api/agent/sessions')

  test('two readers mounted together send one request and show the same rows', async () => {
    const wrapper = withQueries()
    const { result } = renderHook(() => ({ page: useActiveSessions({ enabled: true }), tab: useActiveSessions({ enabled: true }) }), { wrapper })
    await waitFor(() => expect(result.current.tab.sessions).toHaveLength(1))
    expect(result.current.page.sessions).toEqual(result.current.tab.sessions)
    expect(sessionReads()).toHaveLength(1)
    expect(sessionReads()[0][1]).toEqual({ cache: 'no-store', signal: expect.any(AbortSignal) })
  })

  test('an answer that did not change keeps the same lists, so the page and the rows do not render again', async () => {
    const { result } = await mounted()
    const before = { sessions: result.current.sessions, jobs: result.current.jobs, row: result.current.sessions[0] }
    await act(async () => { await result.current.refetch() })
    expect(sessionReads()).toHaveLength(2)
    expect(result.current.sessions).toBe(before.sessions)
    expect(result.current.jobs).toBe(before.jobs)
    expect(result.current.sessions[0]).toBe(before.row)
    // The time an answer listed a row is the cache's own (the keeping rule), never shown.
    expect(result.current.sessions[0]).not.toHaveProperty('listedAt')
  })

  test('the tab on screen reads every 3 s; off screen, 5 s while there are rows and 10 s while there are none', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      const wrapper = withQueries()
      const hook = renderHook(({ fastPoll }) => useActiveSessions({ enabled: true, fastPoll }), { wrapper, initialProps: { fastPoll: true } })
      await waitFor(() => expect(hook.result.current.sessions).toHaveLength(1))
      await act(async () => { await vi.advanceTimersByTimeAsync(3_000) })
      expect(sessionReads()).toHaveLength(2)
      hook.rerender({ fastPoll: false })
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000) })
      expect(sessionReads()).toHaveLength(3)
      answer = () => json(200, { sessions: [], jobs: [], non_msf_sessions: [] })
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000) })
      expect(sessionReads()).toHaveLength(4)
      // A session the agent opens elsewhere shows within the idle pace (master polled every 5 s).
      expect(SESSIONS_IDLE_POLL_MS).toBe(10_000)
      await act(async () => { await vi.advanceTimersByTimeAsync(SESSIONS_IDLE_POLL_MS - 1_000) })
      expect(sessionReads()).toHaveLength(4)
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
      expect(sessionReads()).toHaveLength(5)
    } finally {
      vi.useRealTimers()
    }
  })

  test('an agent tool that ended reads the lists again at once, not at the next poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
      const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
      answer = () => json(200, { sessions: [], jobs: [], non_msf_sessions: [] })
      const { result } = renderHook(() => useActiveSessions({ enabled: true }), { wrapper })
      await waitFor(() => expect(sessionReads()).toHaveLength(1))
      answer = () => json(200, LIVE)
      await act(async () => { await invalidateAgentSessions(client) })
      expect(sessionReads()).toHaveLength(2)
      expect(result.current.sessions).toHaveLength(1)
    } finally {
      vi.useRealTimers()
    }
  })
})
