/**
 * Reading the session again after an identity change (SHELL-6, admin review X-1):
 *
 * - two quick reads (two act-as switches): only the latest one started sets the user, whichever
 *   answer lands last;
 * - an answer equal to the session shown re-renders no reader;
 * - signing out drops every cached query before the sign-in page loads.
 *
 * Run: npx vitest run --no-file-parallelism src/providers/AuthProvider.refresh.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import React from 'react'
import { AuthProvider, useAuth } from './AuthProvider'

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } })
const ADMIN = { id: 'admin-1', name: 'Ada', email: 'ada@example.com', role: 'admin', capabilities: ['users:impersonate'] }
const acting = (id: string) => ({ ...ADMIN, actingAs: { id, name: id, email: `${id}@example.com`, accountType: 'member', reason: null, endsAt: null } })

let auth: ReturnType<typeof useAuth> | null = null
const renders: number[] = []
function Reader() {
  const value = useAuth()
  React.useEffect(() => { auth = value })
  renders.push(renders.length)
  return <span data-testid="acting">{value.user?.actingAs?.id ?? 'self'}</span>
}
const reader = <Reader />

/** Each /api/auth/me read waits for the test to answer it. */
let pending: Array<(res: Response) => void>
const realLocation = window.location

beforeEach(() => {
  pending = []
  renders.length = 0
  vi.stubGlobal('fetch', vi.fn((url: unknown) => {
    if (String(url) === '/api/auth/logout') return Promise.resolve(json({ success: true }))
    return new Promise<Response>(resolve => pending.push(resolve))
  }))
  Object.defineProperty(window, 'location', { configurable: true, value: { ...realLocation, pathname: '/graph', href: '/graph' } })
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  Object.defineProperty(window, 'location', { configurable: true, value: realLocation })
})

async function hydrated(client?: QueryClient) {
  const tree = <AuthProvider>{reader}</AuthProvider>
  render(client ? <QueryClientProvider client={client}>{tree}</QueryClientProvider> : tree)
  await waitFor(() => expect(pending).toHaveLength(1))
  await act(async () => { pending.shift()!(json(ADMIN)) })
  await waitFor(() => expect(auth?.user?.id).toBe('admin-1'))
}

describe('AuthProvider.refresh()', () => {
  test('two quick reads: the first answer landing last does not undo the second', async () => {
    await hydrated()
    let first!: Promise<void>
    let second!: Promise<void>
    act(() => { first = auth!.refresh() })
    act(() => { second = auth!.refresh() })
    expect(pending).toHaveLength(2)
    const [answerFirst, answerSecond] = pending
    await act(async () => { answerSecond(json(acting('member-2'))); await second })
    expect(screen.getByTestId('acting')).toHaveTextContent('member-2')
    await act(async () => { answerFirst(json(acting('member-1'))); await first })
    expect(screen.getByTestId('acting')).toHaveTextContent('member-2')
  })

  test('an answer equal to the session shown re-renders no reader', async () => {
    await hydrated()
    const before = renders.length
    let read!: Promise<void>
    act(() => { read = auth!.refresh() })
    await act(async () => { pending.shift()!(json({ ...ADMIN })); await read })
    expect(renders.length).toBe(before)
  })
})

describe('AuthProvider.logout()', () => {
  test('drops every cached query, then loads the sign-in page', async () => {
    const client = new QueryClient()
    client.setQueryData(['all-reports'], [{ id: 'r1' }])
    client.setQueryData(['plugins', 'contributions'], { links: ['/plugins/p'] })
    await hydrated(client)
    await act(async () => { await auth!.logout() })
    expect(client.getQueryCache().getAll()).toEqual([])
    expect(window.location.href).toBe('/login')
  })
})
