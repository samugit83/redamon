/**
 * The remediation list is read once per project and patched by its own mutations (CFX-1, CFX-5).
 *
 * Every filter click was a new server read that blanked the table, and every dismiss or delete
 * re-read the whole list (twice with a filter on). The filters now apply to the cached list, a PUT
 * writes its answer into it and a DELETE drops the row; an answer that lands after a project
 * switch patches the project it was sent for.
 *
 * Run: npx vitest run src/hooks/useRemediations.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import type { ReactNode } from 'react'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { projectKeys } from '@/lib/queryKeys'
import type { Remediation } from '@/lib/cypherfix-types'
import { useRemediations, type UseRemediationsOptions } from './useRemediations'

function rem(id: string, over: Partial<Remediation> = {}): Remediation {
  return { id, projectId: 'p1', title: `Fix ${id}`, severity: 'high', status: 'pending', priority: 1, ...over } as Remediation
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

interface Call { url: string; method: string; signal?: AbortSignal | null }
let calls: Call[]
let route: (url: URL, init: RequestInit | undefined) => Response | Promise<Response>
let client: QueryClient

const listReads = (projectId: string) =>
  calls.filter((c) => c.method === 'GET' && c.url === `/api/remediations?projectId=${projectId}`)

beforeEach(() => {
  calls = []
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  route = () => json([])
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(String(input), 'http://redamon.test')
    calls.push({ url: `${url.pathname}${url.search}`, method: init?.method ?? 'GET', signal: init?.signal })
    return route(url, init)
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function mount(initial: UseRemediationsOptions) {
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return renderHook((props: UseRemediationsOptions) => useRemediations(props), { wrapper, initialProps: initial })
}

describe('the remediation list', () => {
  test('a filter applies to the rows already read: no request, no empty table', async () => {
    route = () => json([rem('r1'), rem('r2', { severity: 'low', status: 'dismissed' })])
    const { result, rerender } = mount({ projectId: 'p1' })
    await waitFor(() => expect(result.current.remediations).toHaveLength(2))

    rerender({ projectId: 'p1', severity: 'low' })
    expect(result.current.remediations.map((r) => r.id)).toEqual(['r2'])
    expect(result.current.isLoading).toBe(false)
    rerender({ projectId: 'p1', status: 'pending' })
    expect(result.current.remediations.map((r) => r.id)).toEqual(['r1'])
    expect(result.current.allRemediations).toHaveLength(2)
    expect(listReads('p1')).toHaveLength(1)
  })

  test('a dismiss writes the answered row into the list without reading it again', async () => {
    route = (url, init) => init?.method === 'PUT'
      ? json(rem('r1', { status: 'dismissed' }))
      : json([rem('r1'), rem('r2')])
    const { result } = mount({ projectId: 'p1', status: 'pending' })
    await waitFor(() => expect(result.current.remediations).toHaveLength(2))

    await act(() => result.current.updateRemediationAsync({ id: 'r1', data: { status: 'dismissed' } }))

    // The filter on pending now hides it; the full list holds the server's row.
    await waitFor(() => expect(result.current.remediations.map((r) => r.id)).toEqual(['r2']))
    expect(result.current.allRemediations.find((r) => r.id === 'r1')?.status).toBe('dismissed')
    expect(listReads('p1')).toHaveLength(1)
  })

  test('a delete drops the row without reading the list again', async () => {
    route = (url, init) => init?.method === 'DELETE' ? json({ success: true }) : json([rem('r1'), rem('r2')])
    const { result } = mount({ projectId: 'p1' })
    await waitFor(() => expect(result.current.remediations).toHaveLength(2))

    await act(() => result.current.deleteRemediationAsync('r1'))

    await waitFor(() => expect(result.current.remediations.map((r) => r.id)).toEqual(['r2']))
    expect(listReads('p1')).toHaveLength(1)
  })

  test('a CodeFix refresh reads the one row, not the list', async () => {
    route = (url) => url.pathname === '/api/remediations/r1'
      ? json(rem('r1', { status: 'pr_created' }))
      : json([rem('r1'), rem('r2')])
    const { result } = mount({ projectId: 'p1' })
    await waitFor(() => expect(result.current.remediations).toHaveLength(2))

    await act(() => result.current.refreshRemediation('r1'))

    await waitFor(() => expect(result.current.allRemediations.find((r) => r.id === 'r1')?.status).toBe('pr_created'))
    expect(listReads('p1')).toHaveLength(1)
  })
})

describe('a project switch', () => {
  test('shows only the new project, and the old read is aborted', async () => {
    let releaseP1!: (r: Response) => void
    route = (url) => url.searchParams.get('projectId') === 'p1'
      ? new Promise<Response>((resolve) => { releaseP1 = resolve })
      : json([rem('b1', { projectId: 'p2' })])
    const { result, rerender } = mount({ projectId: 'p1' })
    await waitFor(() => expect(listReads('p1')).toHaveLength(1))

    rerender({ projectId: 'p2' })
    await waitFor(() => expect(result.current.remediations.map((r) => r.id)).toEqual(['b1']))
    expect(listReads('p1')[0].signal?.aborted).toBe(true)

    releaseP1(json([rem('a1')]))
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)))
    expect(result.current.remediations.map((r) => r.id)).toEqual(['b1'])
  })

  test('a dismiss answered after the switch patches the project it was sent for', async () => {
    let releasePut!: (r: Response) => void
    route = (url, init) => {
      if (init?.method === 'PUT') return new Promise<Response>((resolve) => { releasePut = resolve })
      return url.searchParams.get('projectId') === 'p1'
        ? json([rem('r1')])
        : json([rem('r1', { projectId: 'p2', title: 'Same id, other project' })])
    }
    const { result, rerender } = mount({ projectId: 'p1' })
    await waitFor(() => expect(result.current.remediations).toHaveLength(1))

    let done!: Promise<unknown>
    act(() => { done = result.current.updateRemediationAsync({ id: 'r1', data: { status: 'dismissed' } }) })
    rerender({ projectId: 'p2' })
    await waitFor(() => expect(result.current.remediations[0]?.title).toBe('Same id, other project'))

    releasePut(json(rem('r1', { status: 'dismissed' })))
    await act(() => done)
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)))

    expect(client.getQueryData<Remediation[]>(projectKeys.remediations('p1'))?.[0].status).toBe('dismissed')
    expect(result.current.remediations[0].status).toBe('pending')
  })
})
