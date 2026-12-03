/**
 * The footer meter's poll (SHELL-5, API-7): every 15 s, only for a signed-in person, and never
 * again after a 401.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { AuthContext } from '@/providers/authContext'
import type { AuthContextValue } from '@/providers/AuthProvider'
import { SYSTEM_STATS_POLL_MS, useSystemStats } from './useSystemStats'

const STATS = { mem: { host_total: 1, available: 1 }, cpu: { percent: 1, cores: 1 }, governor_enabled: true }

let fetchSpy: ReturnType<typeof vi.fn>
let client: QueryClient

function auth(user: AuthContextValue['user'], isLoading = false): AuthContextValue {
  return {
    user, isLoading, capabilities: new Set(), flags: null, sessionError: null,
    login: vi.fn(), logout: vi.fn(), refresh: vi.fn(),
  }
}

const SIGNED_IN = { id: 'u1', name: 'Member', email: 'member@example.com', role: 'standard' as const }

function Probe() {
  useSystemStats()
  return null
}

function mount(value: AuthContextValue | null) {
  const tree = (children: ReactNode) => (
    <QueryClientProvider client={client}>
      {value === null ? children : <AuthContext.Provider value={value}>{children}</AuthContext.Provider>}
    </QueryClientProvider>
  )
  return render(tree(<Probe />))
}

/** Advances the clock and lets React Query hand its results to the hook. */
async function advance(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

const statsCalls = () => fetchSpy.mock.calls.filter(([url]) => url === '/api/system/stats').length

beforeEach(() => {
  vi.useFakeTimers()
  client = new QueryClient()
  fetchSpy = vi.fn(async () => new Response(JSON.stringify(STATS), { status: 200 }))
  vi.stubGlobal('fetch', fetchSpy)
})

afterEach(() => {
  cleanup()
  client.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('useSystemStats', () => {
  test('signed out: no read, however long the page stays', async () => {
    mount(auth(null))
    await advance(SYSTEM_STATS_POLL_MS * 4)
    expect(statsCalls()).toBe(0)
  })

  test('while the session is still being read: no read', async () => {
    mount(auth(null, true))
    await advance(SYSTEM_STATS_POLL_MS)
    expect(statsCalls()).toBe(0)
  })

  test('signed in: one read, then one every 15 s', async () => {
    mount(auth(SIGNED_IN))
    await advance(0)
    expect(statsCalls()).toBe(1)
    await advance(SYSTEM_STATS_POLL_MS - 1)
    expect(statsCalls()).toBe(1)
    await advance(1)
    expect(statsCalls()).toBe(2)
  })

  test('a 401 (the session ended) stops the poll', async () => {
    fetchSpy.mockImplementation(async () => new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 }))
    mount(auth(SIGNED_IN))
    await advance(0)
    expect(statsCalls()).toBe(1)
    await advance(SYSTEM_STATS_POLL_MS * 3)
    expect(statsCalls()).toBe(1)
  })

  test('any other failure keeps polling', async () => {
    fetchSpy.mockImplementation(async () => new Response('{}', { status: 503 }))
    mount(auth(SIGNED_IN))
    await advance(0)
    await advance(SYSTEM_STATS_POLL_MS)
    expect(statsCalls()).toBe(2)
  })

  test('outside an AuthProvider (a component rendered alone) the read is not gated', async () => {
    mount(null)
    await advance(0)
    expect(statsCalls()).toBe(1)
  })
})
