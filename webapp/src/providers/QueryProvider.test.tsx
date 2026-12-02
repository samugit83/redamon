/**
 * The app-wide retry policy (SHELL-7, ACC-1): a 4xx is never retried, a 5xx or a request with no
 * answer gets one more try. Signed out, React Query's default of 3 retries sent every shell read
 * four times.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, act } from '@testing-library/react'
import { useQuery } from '@tanstack/react-query'
import { ApiError, readApiError } from '@/lib/apiError'
import { QueryProvider, retryRead } from './QueryProvider'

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
    expect(fetchSpy).toHaveBeenCalledTimes(1)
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
