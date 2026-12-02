/**
 * The project list is one request per page (SHELL-9). The header's picker and a page that lists
 * projects (here /reports) read it under one key, and neither reads before the session names the
 * user: they used to ask `/api/projects` while ProjectProvider's user id was still null, then
 * `/api/projects?userId=` again once it was set, two requests for the same list.
 *
 * Run: npx vitest run --no-file-parallelism src/components/layout/GlobalHeader/ProjectSelector/ProjectSelector.oneList.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { retryRead } from '@/providers/QueryProvider'

const h = vi.hoisted(() => ({ userId: null as string | null }))

vi.mock('next/navigation', () => ({ usePathname: () => '/reports' }))
vi.mock('@/context/NavigationGuardContext', () => ({
  useGuardedRouter: () => ({ push: vi.fn(), pushUnguarded: vi.fn() }),
  useNavigationGuard: () => null,
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({
    currentProject: null, setCurrentProject: vi.fn(), userId: h.userId, checkAccessNow: vi.fn(), projectLoadError: null,
  }),
}))
vi.mock('@/providers/AuthProvider', () => ({ useOptionalAuth: () => null }))
vi.mock('@/hooks/useReports', () => ({
  useAllReports: () => ({
    reports: [], isLoading: false, error: null, generate: vi.fn(), isGenerating: false, generateError: null,
    deleteReportAsync: vi.fn(), isDeleting: false, hasNextPage: false, loadMore: vi.fn(), isLoadingMore: false,
  }),
}))
vi.mock('@/components/ui', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/components/ui')>()),
  useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }),
  WikiInfoButton: () => null,
}))
vi.mock('@/components/shared/FeatureModelGate', () => ({ FeatureModelLine: () => null }))

import { ProjectSelector } from './ProjectSelector'
import ReportsPage from '@/app/reports/page'

let fetchSpy: ReturnType<typeof vi.fn>
let client: QueryClient

const listReads = () => fetchSpy.mock.calls.map(([url]) => String(url)).filter((u) => u.startsWith('/api/projects'))

function shell() {
  return (
    <QueryClientProvider client={client}>
      <ProjectSelector />
      <ReportsPage />
    </QueryClientProvider>
  )
}

beforeEach(() => {
  h.userId = null
  client = new QueryClient({ defaultOptions: { queries: { retry: retryRead } } })
  fetchSpy = vi.fn(async () => new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } }))
  vi.stubGlobal('fetch', fetchSpy)
})

afterEach(() => {
  cleanup()
  client.clear()
  vi.unstubAllGlobals()
})

describe('the project list on a page with the header', () => {
  test('before the session names the user, nothing is read; then the header and the page make one request', async () => {
    const { rerender } = render(shell())
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
    expect(listReads()).toEqual([])

    h.userId = 'user-1'
    rerender(shell())
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
    expect(listReads()).toEqual(['/api/projects?userId=user-1'])
  })
})
