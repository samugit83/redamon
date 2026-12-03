/**
 * Switching whom the admin acts as drops what was read as the previous account (SHELL-6, admin review
 * X-1). Most query keys do not name the account (['all-reports'], ['plugins', 'contributions'], a
 * shared project's keys), so after the session is read again no query holds the previous account's
 * data, then the server-rendered tree is refreshed. A switch refused while the admin is still
 * themselves keeps both.
 *
 * The new account's reads have already started when the cache is dropped (its user id is set first):
 * a mounted observer must end up with the new account's answer, never the previous one's rows and
 * never stuck loading because its fetch was cancelled under it.
 *
 * Run: npx vitest run --no-file-parallelism src/providers/ProjectProvider.identityCache.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'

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

/** The queries that hold data, by the first part of their key. */
const holding = () => h.client.getQueryCache().getAll().filter(q => q.state.data !== undefined).map(q => q.queryKey[0])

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
  h.router = { replace: () => {}, push: () => {}, refresh: vi.fn(() => { h.order.push(`router.refresh with ${holding().length} holding data`) }) }
  h.auth = {
    user: { id: 'admin-1', actingAs: null, impersonation: { maxMinutes: 120, reasonRequired: false } },
    isLoading: false,
    refresh: vi.fn(async () => { h.order.push(`session with ${holding().length} holding data`) }),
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
  test('acting as another account: the session, then the cached data dropped, then the router refreshed', async () => {
    await mount()
    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['POST act-as', 'session with 2 holding data', 'router.refresh with 0 holding data'])
    expect(screen.getByTestId('userId')).toHaveTextContent('member-1')
  })

  test('the step-up switch does the same', async () => {
    await mount()
    fireEvent.click(screen.getByText('switch with password'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(holding()).toEqual([])
  })

  test('a switch refused while the admin is still themselves keeps the cache and the tree', async () => {
    h.actAsOk = false
    await mount()
    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.order).toContain('session with 2 holding data'))
    await new Promise(r => setTimeout(r, 20))
    expect(holding()).toEqual(['all-reports', 'plugins'])
    expect(h.router.refresh).not.toHaveBeenCalled()
  })
})

describe('permissions on: the server holds the impersonation', () => {
  test('starting it (dialog confirmed) drops the cached data after the session, then refreshes the router', async () => {
    h.permissions = true
    await mount()
    fireEvent.click(screen.getByText('switch'))
    fireEvent.change(await screen.findByLabelText('Your password'), { target: { value: 'pw' } })
    fireEvent.click(screen.getByRole('button', { name: /^Act as/ }))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['POST act-as', 'session with 2 holding data', 'router.refresh with 0 holding data'])
  })

  test('stopping it does the same', async () => {
    h.permissions = true
    h.auth.user = { ...h.auth.user, actingAs: { id: 'member-1' } }
    render(<QueryClientProvider client={h.client}><ProjectProvider><Consumer /></ProjectProvider></QueryClientProvider>)
    await waitFor(() => expect(screen.getByTestId('userId')).toHaveTextContent('member-1'))
    h.order.length = 0
    fireEvent.click(screen.getByText('back'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    expect(h.order).toEqual(['DELETE act-as', 'session with 2 holding data', 'router.refresh with 0 holding data'])
  })
})

describe('mounted readers across the switch, with a real QueryClient', () => {
  /** Whom the server reads as: the act-as cookie the POST just set. */
  let readsAs: string
  /** The member's project-list reads, answered when the test says so. */
  let memberReads: Array<() => void>
  let memberReadStarted: () => void

  /** A key that names no account, as ['all-reports'] does; nothing here re-renders it on a switch. */
  function Reports() {
    const { data, isPending } = useQuery({ queryKey: ['all-reports'], queryFn: async () => [`report read as ${readsAs}`] })
    return <span data-testid="reports">{isPending ? 'loading' : data?.join(',')}</span>
  }
  /** A key that names the account, read as soon as the provider names the new one. */
  function Projects() {
    const { userId } = useProject()
    const { data, isPending } = useQuery({
      queryKey: ['projects', userId],
      enabled: !!userId,
      queryFn: () => (userId === 'member-1'
        ? new Promise<string>((resolve) => { memberReads.push(() => resolve(`projects of ${userId}`)); memberReadStarted() })
        : Promise.resolve(`projects of ${userId}`)),
    })
    return <span data-testid="projects">{isPending ? 'loading' : data}</span>
  }

  beforeEach(() => {
    readsAs = 'admin-1'
    memberReads = []
    h.client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const started = new Promise<void>((r) => { memberReadStarted = r })
    // The session is read again only once the member's own read is in flight, as in the page: the
    // provider names the new account before it drops the cache.
    h.auth.refresh = vi.fn(async () => { await started })
    const answer = vi.mocked(fetch).getMockImplementation()!
    vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: RequestInit) => {
      if (String(url) === '/api/auth/act-as' && init?.method === 'POST') {
        readsAs = (JSON.parse(String(init.body)) as { targetUserId: string }).targetUserId
      }
      return answer(url as string, init)
    }))
  })

  test('a reader of a key without the account shows nothing of the previous one, then the new answer', async () => {
    render(
      <QueryClientProvider client={h.client}>
        <ProjectProvider><Consumer /><Reports /><Projects /></ProjectProvider>
      </QueryClientProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('reports')).toHaveTextContent('report read as admin-1'))

    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByTestId('reports')).toHaveTextContent('report read as member-1'))
    expect(screen.getByTestId('reports')).not.toHaveTextContent('admin-1')
  })

  test('a read the new account started before the switch dropped the cache ends with its data, not loading', async () => {
    render(
      <QueryClientProvider client={h.client}>
        <ProjectProvider><Consumer /><Reports /><Projects /></ProjectProvider>
      </QueryClientProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('projects')).toHaveTextContent('projects of admin-1'))

    fireEvent.click(screen.getByText('switch'))
    await waitFor(() => expect(h.router.refresh).toHaveBeenCalled())
    // Every read of the member's list answers, the one in flight at the switch included.
    await act(async () => { memberReads.splice(0).forEach((answer) => answer()) })
    await waitFor(() => expect(screen.getByTestId('projects')).toHaveTextContent('projects of member-1'))
  })
})
