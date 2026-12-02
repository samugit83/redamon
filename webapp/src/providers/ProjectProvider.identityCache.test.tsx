/**
 * Switching whom the admin acts as drops what was read as the previous account (SHELL-6, admin review
 * X-1). Most query keys do not name the account (['all-reports'], ['plugins', 'contributions'], a
 * shared project's keys), so after the session is read again every cached query goes, then the
 * server-rendered tree is refreshed. A switch refused while the admin is still themselves keeps both.
 *
 * Run: npx vitest run --no-file-parallelism src/providers/ProjectProvider.identityCache.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

const h = vi.hoisted(() => ({
  order: [] as string[],
  permissions: false,
  actAsOk: true,
  client: null as unknown as import('@tanstack/react-query').QueryClient,
  router: { replace: () => {}, push: () => {}, refresh: () => {} },
  search: new URLSearchParams(''),
  auth: null as unknown as { user: { id: string; actingAs?: { id: string } | null; impersonation?: unknown }; isLoading: boolean; refresh: () => Promise<void> },
}))
vi.mock('@/hooks/useCan', () => ({ useCan: () => true, useRbacFlags: () => (h.permissions ? { permissions: true } : null) }))
vi.mock('@/providers/AuthProvider', () => ({ useAuth: () => h.auth }))
vi.mock('next/navigation', () => ({
  useSearchParams: () => h.search,
  useRouter: () => h.router,
  usePathname: () => '/graph',
}))

import { ProjectProvider, useProject } from './ProjectProvider'

const cached = () => h.client.getQueryCache().getAll().map(q => q.queryKey[0])

function Consumer() {
  const { userId, setUserId } = useProject()
  return (
    <div>
      <span data-testid="userId">{userId ?? 'null'}</span>
      <button onClick={() => void setUserId('member-1')}>switch</button>
      <button onClick={() => void setUserId('member-1', { stepUpPassword: 'pw', reason: 'r', durationMinutes: 10 })}>switch with password</button>
      <button onClick={() => void setUserId('admin-1')}>back</button>
    </div>
  )
}

beforeEach(() => {
  localStorage.clear()
  h.order.length = 0
  h.permissions = false
  h.actAsOk = true
  h.client = new QueryClient()
  h.client.setQueryData(['all-reports'], [{ id: 'r1' }])
  h.client.setQueryData(['plugins', 'contributions'], { links: ['/plugins/p'] })
  h.router = { replace: () => {}, push: () => {}, refresh: vi.fn(() => { h.order.push(`router.refresh with ${cached().length} cached`) }) }
  h.auth = {
    user: { id: 'admin-1', actingAs: null, impersonation: { maxMinutes: 120, reasonRequired: false } },
    isLoading: false,
    refresh: vi.fn(async () => { h.order.push(`session with ${cached().length} cached`) }),
  }
  vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: RequestInit) => {
    const u = String(url)
    const method = init?.method ?? 'GET'
    if (u === '/api/auth/act-as') h.order.push(`${method} act-as`)
    const ok = !(u === '/api/auth/act-as' && method === 'POST' && !h.actAsOk)
    return new Response(JSON.stringify(ok ? {} : { error: 'User not found' }), { status: ok ? 200 : 404 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

async function mount() {
  render(<QueryClientProvider client={h.client}><ProjectProvider><Consumer /></ProjectProvider></QueryClientProvider>)
  await waitFor(() => expect(screen.getByTestId('userId')).toHaveTextContent('admin-1'))
  h.order.length = 0
}

describe('permissions off: the browser holds the pick', () => {
  test('acting as another account: the session, then the cache cleared, then the router refreshed', async () => {
    await mount()
    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['POST act-as', 'session with 2 cached', 'router.refresh with 0 cached'])
    expect(screen.getByTestId('userId')).toHaveTextContent('member-1')
  })

  test('the step-up switch does the same', async () => {
    await mount()
    fireEvent.click(screen.getByText('switch with password'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(cached()).toEqual([])
  })

  test('a switch refused while the admin is still themselves keeps the cache and the tree', async () => {
    h.actAsOk = false
    await mount()
    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.order).toContain('session with 2 cached'))
    await new Promise(r => setTimeout(r, 20))
    expect(cached()).toEqual(['all-reports', 'plugins'])
    expect(h.router.refresh).not.toHaveBeenCalled()
  })
})

describe('permissions on: the server holds the impersonation', () => {
  test('starting it (dialog confirmed) clears the cache after the session, then refreshes the router', async () => {
    h.permissions = true
    await mount()
    fireEvent.click(screen.getByText('switch'))
    fireEvent.change(await screen.findByLabelText('Your password'), { target: { value: 'pw' } })
    fireEvent.click(screen.getByRole('button', { name: /^Act as/ }))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['POST act-as', 'session with 2 cached', 'router.refresh with 0 cached'])
  })

  test('stopping it does the same', async () => {
    h.permissions = true
    h.auth.user = { ...h.auth.user, actingAs: { id: 'member-1' } }
    render(<QueryClientProvider client={h.client}><ProjectProvider><Consumer /></ProjectProvider></QueryClientProvider>)
    await waitFor(() => expect(screen.getByTestId('userId')).toHaveTextContent('member-1'))
    h.order.length = 0
    fireEvent.click(screen.getByText('back'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['DELETE act-as', 'session with 2 cached', 'router.refresh with 0 cached'])
  })
})
