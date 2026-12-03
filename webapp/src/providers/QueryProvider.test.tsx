/**
 * The app-wide retry policy (SHELL-7, ACC-1): a 4xx is never retried, a 5xx or a request with no
 * answer gets one more try. Signed out, React Query's default of 3 retries sent every shell read
 * four times.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { useEffect } from 'react'
import { render, cleanup, act } from '@testing-library/react'
import { QueryClient, focusManager, useQuery, useQueryClient, type Query } from '@tanstack/react-query'
import { ApiError, readApiError } from '@/lib/apiError'
import { userKeys } from '@/lib/queryKeys'
import {
  AppQueryClient,
  IDENTITY_READ_GAP_MS,
  IDENTITY_READ_URL,
  QueryProvider,
  resumeBackgroundReads,
  retryRead,
  sessionIdentity,
  setCacheIdentity,
} from './QueryProvider'

const callsTo = (spy: ReturnType<typeof vi.fn>, url: string) => spy.mock.calls.filter(([u]) => u === url).length

describe('retryRead', () => {
  test.each([400, 401, 403, 404, 409, 429])('an ApiError with HTTP %i is never retried', (status) => {
    expect(retryRead(0, new ApiError({ reason: 'x', status }))).toBe(false)
  })

  test.each([500, 502, 503, 504])('HTTP %i gets exactly one more try', (status) => {
    const error = new ApiError({ reason: 'x', status })
    expect(retryRead(0, error)).toBe(true)
    expect(retryRead(1, error)).toBe(false)
  })

  test('no answer at all (status 0, a fetch TypeError, an Error with no status) gets one more try', () => {
    for (const error of [new ApiError({ reason: 'x', status: 0 }), new TypeError('fetch failed'), new Error('HTTP 500'), null]) {
      expect(retryRead(0, error)).toBe(true)
      expect(retryRead(1, error)).toBe(false)
    }
  })
})

describe('QueryProvider', () => {
  let fetchSpy: ReturnType<typeof vi.fn>

  function Reader({ url }: { url: string }) {
    useQuery({
      queryKey: [url],
      queryFn: async () => {
        const res = await fetch(url)
        if (!res.ok) throw await readApiError(res, 'Failed')
        return res.json()
      },
    })
    return null
  }

  async function settle() {
    // Past React Query's back-off before a retry (1 s for the first).
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
  }

  beforeEach(() => {
    vi.useFakeTimers()
    fetchSpy = vi.fn()
    vi.stubGlobal('fetch', fetchSpy)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  test('a signed-out read is asked once', async () => {
    fetchSpy.mockImplementation(async () => new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 }))
    render(<QueryProvider><Reader url="/api/users" /></QueryProvider>)
    await settle()
    expect(callsTo(fetchSpy, '/api/users')).toBe(1)
    // The 401 pause asks whether the session is still there, once.
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(1)
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  test('a server failure is asked twice, then left to the page', async () => {
    fetchSpy.mockImplementation(async () => new Response(JSON.stringify({ error: 'down' }), { status: 503 }))
    render(<QueryProvider><Reader url="/api/projects" /></QueryProvider>)
    await settle()
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  test('a blip with no answer is recovered by the one retry', async () => {
    fetchSpy
      .mockRejectedValueOnce(new TypeError('fetch failed'))
      .mockImplementation(async () => new Response('{}', { status: 200 }))
    render(<QueryProvider><Reader url="/api/user/preferences" /></QueryProvider>)
    await settle()
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })
})

/**
 * SHELL-16 / X-5: an ended session left every poller of every open tab collecting a 401 forever.
 * A 401 now stops the reads nobody asked for until the session reads back; what the person asks
 * for still runs.
 */
describe('the 401 pause', () => {
  const POLL_MS = 5_000
  // Out of phase with POLL_MS: `/api/b` has no tick of its own between the 401 and the pause.
  const B_POLL_MS = 7_000
  let fetchSpy: ReturnType<typeof vi.fn>
  /** What each URL answers now; the identity read answers the signed-in account on a 200. */
  let status: Record<string, number>
  let client: QueryClient

  function Grab() {
    const mine = useQueryClient()
    useEffect(() => { client = mine }, [mine])
    return null
  }

  function Poller({ url, every }: { url: string; every: number | ((query: Query) => number | false) }) {
    useQuery({
      queryKey: [url],
      queryFn: async ({ signal }) => {
        const res = await fetch(url, { signal })
        if (!res.ok) throw await readApiError(res, 'Failed')
        return res.json()
      },
      refetchInterval: every,
      retry: false,
    })
    return null
  }

  async function advance(ms: number) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  }

  async function showTabAgain() {
    await act(async () => {
      focusManager.setFocused(false)
      focusManager.setFocused(true)
      await vi.advanceTimersByTimeAsync(0)
    })
  }

  beforeEach(() => {
    vi.useFakeTimers()
    status = { [IDENTITY_READ_URL]: 401, '/api/a': 200, '/api/b': 200, '/api/stats': 200 }
    fetchSpy = vi.fn(async (url: string) => {
      const code = status[url] ?? 404
      const body = code === 200 ? { id: 'u1' } : { error: 'Unauthorized' }
      return new Response(JSON.stringify(body), { status: code })
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  afterEach(() => {
    cleanup()
    focusManager.setFocused(undefined)
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  /** Two polls; `/api/b` sets its interval as a function and never meets a 401. */
  async function renderPolls() {
    render(
      <QueryProvider>
        <Grab />
        <Poller url="/api/a" every={POLL_MS} />
        <Poller url="/api/b" every={() => B_POLL_MS} />
      </QueryProvider>,
    )
    await advance(0)
    expect(callsTo(fetchSpy, '/api/a')).toBe(1)
    expect(callsTo(fetchSpy, '/api/b')).toBe(1)
  }

  /** The session ends: the next tick of `/api/a` meets a 401. */
  async function endSession() {
    status['/api/a'] = 401
    await advance(POLL_MS)
    expect(client).toBeInstanceOf(AppQueryClient)
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(true)
  }

  test('a 401 stops every poll, a function interval included, and asks for the session once', async () => {
    await renderPolls()
    await endSession()
    const a = callsTo(fetchSpy, '/api/a')
    const b = callsTo(fetchSpy, '/api/b')

    await advance(10 * 60_000)

    expect(callsTo(fetchSpy, '/api/a')).toBe(a)
    expect(callsTo(fetchSpy, '/api/b')).toBe(b)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(1)
  })

  test('the session read back when the tab is shown again resumes every poll', async () => {
    await renderPolls()
    await endSession()
    // Signed in again in another tab.
    Object.assign(status, { [IDENTITY_READ_URL]: 200, '/api/a': 200 })
    await advance(IDENTITY_READ_GAP_MS)
    const a = callsTo(fetchSpy, '/api/a')
    const b = callsTo(fetchSpy, '/api/b')

    await showTabAgain()

    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
    await advance(B_POLL_MS)
    expect(callsTo(fetchSpy, '/api/a')).toBeGreaterThan(a)
    expect(callsTo(fetchSpy, '/api/b')).toBeGreaterThan(b)
  })

  test('a read the person asks for still runs while paused, and one that works ends the pause', async () => {
    await renderPolls()
    await endSession()
    Object.assign(status, { [IDENTITY_READ_URL]: 200, '/api/a': 200 })
    await advance(IDENTITY_READ_GAP_MS)
    const a = callsTo(fetchSpy, '/api/a')

    await act(async () => {
      await client.refetchQueries({ queryKey: ['/api/a'] })
      await vi.advanceTimersByTimeAsync(0)
    })

    expect(callsTo(fetchSpy, '/api/a')).toBe(a + 1)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(2)
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
  })

  test('an identity change (the cache cleared) ends the pause with no session read', async () => {
    await renderPolls()
    await endSession()
    const reads = callsTo(fetchSpy, IDENTITY_READ_URL)

    act(() => client.clear())

    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(reads)
  })

  test('the session is read at most once per gap while reads keep working', async () => {
    await renderPolls()
    await endSession()
    // The session stays ended; a public read keeps working on every click.
    for (let i = 0; i < 5; i++) {
      await act(async () => {
        await client.refetchQueries({ queryKey: ['/api/b'] })
        await vi.advanceTimersByTimeAsync(100)
      })
    }
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(1)

    // The reads that came within the gap are answered by one read at its end.
    await advance(IDENTITY_READ_GAP_MS)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(2)
    await advance(10 * IDENTITY_READ_GAP_MS)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(2)
  })

  test('a poll that stops itself on a 401 (useSystemStats) stays stopped after the resume', async () => {
    const stopsOn401 = (query: Query) => ((query.state.error as { status?: unknown } | null)?.status === 401 ? false : POLL_MS)
    render(
      <QueryProvider>
        <Grab />
        <Poller url="/api/stats" every={stopsOn401} />
      </QueryProvider>,
    )
    await advance(0)
    status['/api/stats'] = 401
    await advance(POLL_MS)
    const stats = callsTo(fetchSpy, '/api/stats')

    act(() => resumeBackgroundReads(client))
    await advance(10 * POLL_MS)

    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
    expect(callsTo(fetchSpy, '/api/stats')).toBe(stats)
  })

  test('resumeBackgroundReads is a no-op on a client without the pause', () => {
    expect(() => resumeBackgroundReads(new QueryClient())).not.toThrow()
    expect(() => resumeBackgroundReads(null)).not.toThrow()
  })
})

/**
 * Final review, item 1: the pause resumed whenever /api/auth/me named any account. A logout clears
 * only its own tab's cache, so after X signed out in tab B and Y signed in there, tab A resumed its
 * polls as Y beside X's rows (the owner's project row included). It resumes only for the account
 * the cache was read as; another account, or none, clears the cache and loads the page again.
 */
describe('the 401 pause resumes only for the account the cache was read as', () => {
  const POLL_MS = 5_000
  let fetchSpy: ReturnType<typeof vi.fn>
  /** What /api/auth/me answers: an account, or a status. */
  let session: { id: string; actingAs?: { id: string } | null } | number
  let pollStatus: number
  let client: QueryClient
  let reload: ReturnType<typeof vi.fn>
  const realLocation = window.location

  function Grab() {
    const mine = useQueryClient()
    useEffect(() => { client = mine }, [mine])
    return null
  }

  function Poller() {
    useQuery({
      queryKey: ['/api/a'],
      queryFn: async ({ signal }) => {
        const res = await fetch('/api/a', { signal })
        if (!res.ok) throw await readApiError(res, 'Failed')
        return res.json()
      },
      refetchInterval: POLL_MS,
      retry: false,
    })
    return null
  }

  async function advance(ms: number) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  }

  /**
   * X's tab: its rows cached, then a poll meets a 401. `atPause` is what the session read that
   * follows the 401 answers.
   */
  async function pausedAs(owner: string, atPause: typeof session) {
    render(<QueryProvider><Grab /><Poller /></QueryProvider>)
    await advance(0)
    setCacheIdentity(client, owner)
    client.setQueryData(['project', 'P1'], { id: 'P1', name: 'Owner project' })
    pollStatus = 401
    session = atPause
    await advance(POLL_MS)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(1)
  }

  async function showTabAgain() {
    await act(async () => {
      focusManager.setFocused(false)
      focusManager.setFocused(true)
      await vi.advanceTimersByTimeAsync(0)
    })
  }

  beforeEach(() => {
    vi.useFakeTimers()
    session = { id: 'u-x' }
    pollStatus = 200
    reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...realLocation, pathname: '/graph', reload } })
    fetchSpy = vi.fn(async (url: string) => {
      if (url === IDENTITY_READ_URL) {
        return typeof session === 'number'
          ? new Response(JSON.stringify({ error: 'Unauthorized' }), { status: session })
          : new Response(JSON.stringify(session), { status: 200 })
      }
      return new Response(JSON.stringify(pollStatus === 200 ? { ok: true } : { error: 'Unauthorized' }), { status: pollStatus })
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  afterEach(() => {
    cleanup()
    focusManager.setFocused(undefined)
    vi.useRealTimers()
    vi.unstubAllGlobals()
    Object.defineProperty(window, 'location', { configurable: true, value: realLocation })
  })

  test('X signed out in another tab: the session read after the 401 clears the cache and loads the page again', async () => {
    await pausedAs('u-x', 401)
    const polls = callsTo(fetchSpy, '/api/a')

    expect(reload).toHaveBeenCalledTimes(1)
    expect(client.getQueryData(['project', 'P1'])).toBeUndefined()
    // Nothing is read until the page is gone, Y's session or not.
    session = { id: 'u-y' }
    pollStatus = 200
    await showTabAgain()
    await advance(10 * POLL_MS)
    expect(callsTo(fetchSpy, '/api/a')).toBe(polls)
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(1)
  })

  test('Y signed in by the time the tab is shown again: the cache is cleared and the page loaded again, no poll resumes', async () => {
    await pausedAs('u-x', 503)
    expect(reload).not.toHaveBeenCalled()
    session = { id: 'u-y' }
    pollStatus = 200
    await advance(IDENTITY_READ_GAP_MS)
    const polls = callsTo(fetchSpy, '/api/a')

    await showTabAgain()

    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(2)
    expect(reload).toHaveBeenCalledTimes(1)
    expect(client.getQueryData(['project', 'P1'])).toBeUndefined()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(true)
    await advance(10 * POLL_MS)
    expect(callsTo(fetchSpy, '/api/a')).toBe(polls)
  })

  test('the same account read back: the polls resume and the cache stays', async () => {
    await pausedAs('u-x', 503)
    session = { id: 'u-x' }
    pollStatus = 200
    await advance(IDENTITY_READ_GAP_MS)
    const polls = callsTo(fetchSpy, '/api/a')

    await showTabAgain()

    expect(reload).not.toHaveBeenCalled()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
    expect(client.getQueryData(['project', 'P1'])).toEqual({ id: 'P1', name: 'Owner project' })
    await advance(POLL_MS)
    expect(callsTo(fetchSpy, '/api/a')).toBeGreaterThan(polls)
  })

  test('the same account read back at once (a route that answered 401 with the session alive): resumed, nothing cleared', async () => {
    await pausedAs('u-x', { id: 'u-x' })
    expect(reload).not.toHaveBeenCalled()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
    expect(client.getQueryData(['project', 'P1'])).toBeDefined()
  })

  test('the same account now acting as another: what the cache holds was read as someone else', async () => {
    await pausedAs('u-x', 503)
    session = { id: 'u-x', actingAs: { id: 'u-z' } }
    await advance(IDENTITY_READ_GAP_MS)
    await showTabAgain()
    expect(reload).toHaveBeenCalledTimes(1)
  })

  test('a session read that got no answer (a 5xx) decides nothing: still paused, the cache kept', async () => {
    await pausedAs('u-x', 503)
    await advance(IDENTITY_READ_GAP_MS)
    await showTabAgain()
    expect(callsTo(fetchSpy, IDENTITY_READ_URL)).toBe(2)
    expect(reload).not.toHaveBeenCalled()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(true)
    expect(client.getQueryData(['project', 'P1'])).toBeDefined()
  })

  test('no account known (nothing told the client): signed out stays paused, and any account resumes, as before', async () => {
    render(<QueryProvider><Grab /><Poller /></QueryProvider>)
    await advance(0)
    pollStatus = 401
    session = 401
    await advance(POLL_MS)
    expect(reload).not.toHaveBeenCalled()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(true)
    session = { id: 'u-y' }
    pollStatus = 200
    await advance(IDENTITY_READ_GAP_MS)
    await showTabAgain()
    expect(reload).not.toHaveBeenCalled()
    expect((client as AppQueryClient).backgroundReadsPaused).toBe(false)
  })

  test('sessionIdentity names the account and the one it acts as', () => {
    expect(sessionIdentity({ id: 'u-x' })).toBe('u-x')
    expect(sessionIdentity({ id: 'u-x', actingAs: null })).toBe('u-x')
    expect(sessionIdentity({ id: 'u-x', actingAs: { id: 'u-z' } })).toBe('u-x>u-z')
    expect(sessionIdentity(null)).toBeNull()
    expect(sessionIdentity({})).toBeNull()
  })
})

describe("the person's own permissions follow a 403 anywhere in the app (W2 review, finding 9)", () => {
  let client: QueryClient | null = null
  function Grab() {
    const qc = useQueryClient()
    useEffect(() => { client = qc })
    return null
  }
  /** A read of another resource that the server refuses. */
  function Refused() {
    useQuery({
      queryKey: ['reports', 'p1'],
      queryFn: async () => { throw new ApiError({ reason: 'Refused', status: 403, code: 'forbidden' }) },
    })
    return null
  }

  afterEach(() => {
    cleanup()
    client = null
  })

  test('with no permissions reader on screen, a 403 still invalidates the cached answer', async () => {
    const { rerender } = render(<QueryProvider><Grab /></QueryProvider>)
    await act(async () => {})
    // The account page read them earlier; nobody reads them now.
    client!.setQueryData(userKeys.permissions('me'), { sets: [] })
    expect(client!.getQueryState(userKeys.permissions('me'))?.isInvalidated).toBe(false)

    rerender(<QueryProvider><Grab /><Refused /></QueryProvider>)
    await act(async () => { await new Promise(r => setTimeout(r, 0)) })
    expect(client!.getQueryState(['reports', 'p1'])?.status).toBe('error')
    expect(client!.getQueryState(userKeys.permissions('me'))?.isInvalidated).toBe(true)
  })

  test('another refusal (a 404) leaves them alone', async () => {
    function Missing() {
      useQuery({
        queryKey: ['reports', 'p2'],
        queryFn: async () => { throw new ApiError({ reason: 'Not found', status: 404 }) },
      })
      return null
    }
    const { rerender } = render(<QueryProvider><Grab /></QueryProvider>)
    await act(async () => {})
    client!.setQueryData(userKeys.permissions('me'), { sets: [] })
    rerender(<QueryProvider><Grab /><Missing /></QueryProvider>)
    await act(async () => { await new Promise(r => setTimeout(r, 0)) })
    expect(client!.getQueryState(['reports', 'p2'])?.status).toBe('error')
    expect(client!.getQueryState(userKeys.permissions('me'))?.isInvalidated).toBe(false)
  })
})
