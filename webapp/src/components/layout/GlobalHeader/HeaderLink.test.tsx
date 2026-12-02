/**
 * Header links (P1-4 as corrected by R#5): no viewport prefetch, one idle warm-up once the page
 * has its data, intent prefetch on pointer and focus, and pending feedback on the clicked link.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import React from 'react'

const mockRouter = { push: vi.fn(), prefetch: vi.fn() }
let mockPending = false
let mockUser: { id: string } | null = { id: 'u1' }
let mockProjectLoading = false

vi.mock('next/navigation', () => ({ useRouter: () => mockRouter }))
vi.mock('next/link', () => ({
  __esModule: true,
  // `prefetch` is Link's own prop, not an anchor attribute.
  default: ({ href, children, ...rest }: React.AnchorHTMLAttributes<HTMLAnchorElement> & { href: string; prefetch?: unknown }) => {
    delete rest.prefetch
    return <a href={href} {...rest}>{children}</a>
  },
  useLinkStatus: () => ({ pending: mockPending }),
}))
vi.mock('@/providers/AuthProvider', () => ({ useOptionalAuth: () => ({ user: mockUser }) }))
vi.mock('@/providers/ProjectProvider', () => ({ useOptionalProject: () => ({ isLoading: mockProjectLoading }) }))

import { HeaderLink, HeaderPrefetcher, PREFETCH_PATIENCE_MS } from './HeaderLink'

let client: QueryClient
// Every idle callback scheduled; an id is its index + 1, and a cancelled or run one is no longer live.
let idle: Array<{ run: () => void; live: boolean }>

function withClient(ui: React.ReactElement) {
  return <QueryClientProvider client={client}>{ui}</QueryClientProvider>
}

const liveIdle = () => idle.filter((e) => e.live)

/** Runs the idle callbacks scheduled and not cancelled so far. */
function runIdle() {
  const due = liveIdle()
  due.forEach((e) => { e.live = false })
  act(() => due.forEach((e) => e.run()))
}

const prefetched = () => mockRouter.prefetch.mock.calls.map((c) => c[0])

beforeEach(() => {
  vi.useFakeTimers()
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  idle = []
  vi.stubGlobal('requestIdleCallback', (run: () => void) => idle.push({ run, live: true }))
  vi.stubGlobal('cancelIdleCallback', (id: number) => { idle[id - 1].live = false })
  mockRouter.prefetch.mockReset()
  mockPending = false
  mockUser = { id: 'u1' }
  mockProjectLoading = false
})

afterEach(() => {
  cleanup()
  client.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('HeaderLink', () => {
  test('pointer and focus ask for the route, the clicked link shows it is pending', () => {
    mockPending = true
    render(<HeaderLink href="/insights">Insights</HeaderLink>)
    const link = screen.getByRole('link', { name: 'Insights' })
    expect(link.querySelector('[data-pending]')).not.toBeNull()
    fireEvent.pointerEnter(link)
    fireEvent.focus(link)
    expect(prefetched()).toEqual(['/insights', '/insights'])
  })

  test('an idle link shows nothing pending and asks for nothing', () => {
    render(<HeaderLink href="/insights">Insights</HeaderLink>)
    expect(screen.getByRole('link', { name: 'Insights' }).querySelector('[data-pending]')).toBeNull()
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
  })

  test("the caller's own handlers still run", () => {
    const onFocus = vi.fn()
    render(<HeaderLink href="/reports" onFocus={onFocus}>Reports</HeaderLink>)
    fireEvent.focus(screen.getByRole('link', { name: 'Reports' }))
    expect(onFocus).toHaveBeenCalledTimes(1)
  })
})

describe('HeaderPrefetcher', () => {
  test('signed out: nothing is warmed', () => {
    mockUser = null
    render(withClient(<HeaderPrefetcher hrefs={['/graph', '/reports']} />))
    act(() => { vi.advanceTimersByTime(PREFETCH_PATIENCE_MS * 2) })
    runIdle()
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
  })

  test('nothing is warmed while the project is still loading', () => {
    mockProjectLoading = true
    render(withClient(<HeaderPrefetcher hrefs={['/graph']} />))
    act(() => { vi.advanceTimersByTime(PREFETCH_PATIENCE_MS * 2) })
    runIdle()
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
  })

  test("waits for the page's reads, then warms each route once in one idle callback", async () => {
    let answer!: (v: unknown) => void
    void client.fetchQuery({ queryKey: ['page-data'], queryFn: () => new Promise((r) => { answer = r }) }).catch(() => {})
    const { rerender } = render(withClient(<HeaderPrefetcher hrefs={['/graph', '/reports']} />))
    runIdle()
    expect(mockRouter.prefetch).not.toHaveBeenCalled()

    await act(async () => {
      answer({})
      // React Query hands its cache events to observers on a zero-delay timer.
      await vi.advanceTimersByTimeAsync(1)
    })
    expect(liveIdle()).toHaveLength(1)
    runIdle()
    expect(prefetched()).toEqual(['/graph', '/reports'])

    // A route that appears later (Ops Config once a project is open) is warmed alone.
    rerender(withClient(<HeaderPrefetcher hrefs={['/graph', '/projects/p1/settings', '/reports']} />))
    runIdle()
    expect(prefetched()).toEqual(['/graph', '/reports', '/projects/p1/settings'])
  })

  test('a page that keeps reading gets its routes warmed after the patience runs out', () => {
    // Cancelled when the test's client is cleared.
    void client.fetchQuery({ queryKey: ['slow'], queryFn: () => new Promise(() => {}) }).catch(() => {})
    render(withClient(<HeaderPrefetcher hrefs={['/cypherfix']} />))
    act(() => { vi.advanceTimersByTime(PREFETCH_PATIENCE_MS - 1) })
    runIdle()
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(1) })
    runIdle()
    expect(prefetched()).toEqual(['/cypherfix'])
  })

  test('without requestIdleCallback (Safari) a timer stands in', () => {
    vi.stubGlobal('requestIdleCallback', undefined)
    render(withClient(<HeaderPrefetcher hrefs={['/traffic']} />))
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
    act(() => { vi.runOnlyPendingTimers() })
    expect(prefetched()).toEqual(['/traffic'])
  })
})
