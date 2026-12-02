/**
 * The reports list keeps its "Load more" pages through a generate or a delete (REP-2, REP-4).
 *
 * Both invalidated the infinite list, which re-read every page reached, one after the other. They
 * now write their result into the cached pages; the list is keyed by the effective user.
 *
 * Run: npx vitest run src/hooks/useReports.list.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import type { ReactNode } from 'react'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { userKeys } from '@/lib/queryKeys'

vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }) }))
vi.mock('@/components/shared/FeatureModelGate', () => ({
  useFeatureModelGate: () => ({ ensureFeatureModel: vi.fn(async () => true), fetchWithFeatureModel: vi.fn((_f: string, run: () => Promise<Response>) => run()) }),
}))

import { useAllReports, type ReportMeta } from './useReports'

const ALPHA = { id: 'p1', name: 'Alpha', targetDomain: 'example.com' }

function report(id: string, over: Partial<ReportMeta> = {}): ReportMeta {
  return {
    id, projectId: 'p1', title: `Report ${id}`, filename: `${id}.html`, fileSize: 10, format: 'html', metrics: {},
    hasNarratives: false, createdAt: '2026-11-01T00:00:00.000Z', project: ALPHA, ...over,
  }
}

interface Call { url: string; method: string }
let calls: Call[]
let pages: Record<string, { rows: ReportMeta[]; next?: string }>
let client: QueryClient

const listReads = () => calls.filter((c) => c.method === 'GET' && c.url.startsWith('/api/reports'))

beforeEach(() => {
  calls = []
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  pages = {
    first: { rows: [report('r1'), report('r2')], next: 'r2' },
    r2: { rows: [report('r3'), report('r4', { projectId: 'p2', project: { id: 'p2', name: 'Beta' } })] },
    r1: { rows: [report('r3'), report('r4')] },
  }
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(String(input), 'http://redamon.test')
    const method = init?.method ?? 'GET'
    calls.push({ url: `${url.pathname}${url.search}`, method })
    if (url.pathname === '/api/reports') {
      const page = pages[url.searchParams.get('cursor') ?? 'first']
      return new Response(JSON.stringify(page.rows), { status: 200, headers: page.next ? { 'X-Next-Cursor': page.next } : {} })
    }
    if (method === 'POST') {
      // The generate answer is the stored row: no `project`, plus the server's own path.
      return new Response(JSON.stringify({ ...report('r9', { project: undefined }), filePath: '/data/reports/r9.html' }), { status: 201 })
    }
    return new Response(JSON.stringify({ success: true }), { status: 200 })
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

async function twoPages() {
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  const hook = renderHook(() => useAllReports(), { wrapper })
  await waitFor(() => expect(hook.result.current.reports).toHaveLength(2))
  await act(() => hook.result.current.loadMore())
  await waitFor(() => expect(hook.result.current.reports).toHaveLength(4))
  return hook
}

describe('the reports list after Load more', () => {
  test('is cached under the effective user', async () => {
    await twoPages()
    expect(client.getQueryData(userKeys.reports('u1'))).toBeDefined()
  })

  test('a delete drops the row and keeps every page, with no request for the list', async () => {
    const { result } = await twoPages()
    await act(() => result.current.deleteReportAsync({ projectId: 'p1', reportId: 'r3' }))
    await waitFor(() => expect(result.current.reports.map((r) => r.id)).toEqual(['r1', 'r2', 'r4']))
    expect(listReads()).toHaveLength(2)
  })

  test('a generate puts the new report first, with its project, and keeps every page', async () => {
    const { result } = await twoPages()
    await act(() => result.current.generate('p1', { ownerModel: true }))
    await waitFor(() => expect(result.current.reports.map((r) => r.id)).toEqual(['r9', 'r1', 'r2', 'r3', 'r4']))
    expect(result.current.reports[0].project?.name).toBe('Alpha')
    expect(result.current.reports[0]).not.toHaveProperty('filePath')
    expect(listReads()).toHaveLength(2)
  })

  test("deleting the row a page's cursor names: Load more starts after the row kept before it", async () => {
    pages.first = { rows: [report('r1'), report('r2')], next: 'r2' }
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
    const { result } = renderHook(() => useAllReports(), { wrapper })
    await waitFor(() => expect(result.current.reports).toHaveLength(2))

    await act(() => result.current.deleteReportAsync({ projectId: 'p1', reportId: 'r2' }))
    await waitFor(() => expect(result.current.reports.map((r) => r.id)).toEqual(['r1']))
    expect(result.current.hasNextPage).toBe(true)

    await act(() => result.current.loadMore())
    expect(listReads().map((c) => c.url)).toEqual(['/api/reports', '/api/reports?cursor=r1'])
  })
})
