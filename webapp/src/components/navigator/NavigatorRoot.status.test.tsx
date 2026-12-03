/**
 * The Navigator's status poll (SHELL-13): read every 60 s only for a signed-in person who holds
 * navigator:use, never on the sign-in pages, and a refusal is not retried.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthContext } from '@/providers/authContext'
import type { AuthContextValue } from '@/providers/AuthProvider'
import type { PermissionId } from '@/lib/authz/permissions'
import { retryRead } from '@/providers/QueryProvider'

let mockPathname = '/graph'
vi.mock('next/navigation', () => ({
  usePathname: () => mockPathname,
  useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ projectId: null, currentProject: null, userId: 'u1' }),
}))

import { NavigatorRoot } from './NavigatorRoot'

const USER = { id: 'u1', name: 'Member', email: 'member@example.com', role: 'standard' as const }

function auth(user: AuthContextValue['user'], held: PermissionId[]): AuthContextValue {
  return {
    user, isLoading: false, capabilities: new Set(held), flags: null, sessionError: null,
    login: vi.fn(), logout: vi.fn(), refresh: vi.fn(),
  }
}

let fetchSpy: ReturnType<typeof vi.fn>
let client: QueryClient

function mount(value: AuthContextValue) {
  return render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={value}>
        <NavigatorRoot />
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
}

const statusReads = () => fetchSpy.mock.calls.filter(([url]) => url === '/api/navigator/status').length

async function advance(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

beforeEach(() => {
  vi.useFakeTimers()
  mockPathname = '/graph'
  client = new QueryClient({ defaultOptions: { queries: { retry: retryRead } } })
  fetchSpy = vi.fn(async () => new Response(JSON.stringify({ enabled: true }), { status: 200 }))
  vi.stubGlobal('fetch', fetchSpy)
})

afterEach(() => {
  cleanup()
  client.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('NavigatorRoot status read', () => {
  test('a person without navigator:use never reads it', async () => {
    mount(auth(USER, ['graph:read']))
    await advance(180_000)
    expect(statusReads()).toBe(0)
  })

  test('a person with navigator:use reads it, then every 60 s', async () => {
    mount(auth(USER, ['navigator:use']))
    await advance(0)
    expect(statusReads()).toBe(1)
    await advance(60_000)
    expect(statusReads()).toBe(2)
  })

  test('signed out, or on a sign-in page: no read', async () => {
    mount(auth(null, []))
    await advance(60_000)
    cleanup()
    mockPathname = '/login'
    mount(auth(USER, ['navigator:use']))
    await advance(60_000)
    expect(statusReads()).toBe(0)
  })

  test('a refusal is read once, not retried', async () => {
    fetchSpy.mockImplementation(async () => new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }))
    mount(auth(USER, ['navigator:use']))
    await advance(10_000)
    expect(statusReads()).toBe(1)
  })
})
