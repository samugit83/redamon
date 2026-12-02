/**
 * A table's column filters stay the table's own while a person types (TABLE-15).
 *
 * The preferences are one cached blob the graph page reads whole, so a filter written to them on
 * every keystroke re-rendered the whole page per key. The filters are written after a pause now;
 * typing re-renders the table and not its parent, and the write still lands: after the pause,
 * at a scope change, at unmount and when the page is left.
 *
 * Run: npx vitest run src/app/graph/hooks/useColumnFilterState.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, renderHook, screen, fireEvent, waitFor, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { useColumnFilterState, FILTER_SAVE_DELAY_MS } from './useColumnFilterState'
import { useUserPreferences } from '@/hooks/useUserPreferences'
import { DataTable } from '../components/DataTable'
import { useTableData } from './useTableData'
import { emptyFilter } from '../utils/columnFilters'
import type { GraphData } from '../types'

interface Patch { featureKey: string; value: any; keepalive: boolean }
let patches: Patch[] = []
let qc: QueryClient

function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  patches = []
  qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
  vi.stubGlobal('fetch', vi.fn(async (_url: string, init?: RequestInit) => {
    if (init?.method === 'PATCH') {
      const body = JSON.parse(init.body as string)
      patches.push({ ...body, keepalive: !!init.keepalive })
      return new Response(JSON.stringify({ [body.featureKey]: body.value }), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const tableFilterPatches = () => patches.filter(p => p.featureKey === 'tableFilters')

const DATA: GraphData = {
  nodes: Array.from({ length: 300 }, (_, i) => ({
    id: `n${i}`, name: `h${i}.example.com`, type: 'Subdomain', properties: {},
  })),
  links: [],
  projectId: 'p1',
}

describe('typing a column filter', () => {
  test('re-renders the table, not the page that reads the preferences', async () => {
    let pageRenders = 0
    function Page() {
      // The graph page reads the whole preferences blob, as here.
      useUserPreferences()
      pageRenders++
      const rows = useTableData(DATA)
      return <DataTable data={DATA} isLoading={false} error={null} rows={rows} globalFilter="" onGlobalFilterChange={() => {}} projectId="p1" />
    }
    render(<Page />, { wrapper })
    await waitFor(() => expect(qc.getQueryData(['user-preferences'])).toBeDefined(), { timeout: 3000 })
    fireEvent.click(screen.getByRole('button', { name: /^Filters/i }))
    const header = screen.getByRole('button', { name: /^Filter by Name( \(active\))?$/ })
    if (header.getAttribute('aria-expanded') === 'false') fireEvent.click(header)
    const box = screen.getByLabelText('Text filter for Name') as HTMLInputElement
    const before = pageRenders

    for (const text of ['h', 'h2', 'h29']) await act(async () => { fireEvent.change(box, { target: { value: text } }) })

    expect(box.value).toBe('h29')
    expect(screen.getByText('(11 rows)')).toBeTruthy()
    expect(pageRenders).toBe(before)

    // After the pause (and the preferences' own debounce): written once, with the last value.
    await waitFor(() => expect(tableFilterPatches()).toHaveLength(1), { timeout: 3000 })
    expect(tableFilterPatches()[0].value.p1.allNodes.name.q).toBe('h29')
  })
})

describe('the filter save', () => {
  const contains = (q: string) => ({ ...emptyFilter(), q })

  function hook(scope = 'allNodes') {
    return renderHook(({ s }) => useColumnFilterState('p1', s), { wrapper, initialProps: { s: scope } })
  }

  test('waits for a pause in the edits', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { result } = hook()
      act(() => result.current.setColumnFilter('name', contains('h')))
      act(() => result.current.setColumnFilter('name', contains('h2')))
      expect(qc.getQueryData<any>(['user-preferences'])?.tableFilters).toBeUndefined()

      act(() => { vi.advanceTimersByTime(FILTER_SAVE_DELAY_MS) })
      expect(qc.getQueryData<any>(['user-preferences']).tableFilters.p1.allNodes.name.q).toBe('h2')
    } finally {
      vi.useRealTimers()
    }
  })

  test('is written under the old scope when the scope changes first', async () => {
    const { result, rerender } = hook('nodeDetails:Domain')
    act(() => result.current.setColumnFilter('name', contains('example')))
    rerender({ s: 'nodeDetails:IP' })

    expect(qc.getQueryData<any>(['user-preferences']).tableFilters.p1['nodeDetails:Domain'].name.q).toBe('example')
    expect(result.current.filters).toEqual({})
  })

  test('is sent as the table unmounts, not left to a timer that outlives it', () => {
    const { result, unmount } = hook()
    act(() => result.current.setColumnFilter('name', contains('example')))
    unmount()

    expect(tableFilterPatches()).toHaveLength(1)
    expect(tableFilterPatches()[0]).toMatchObject({ keepalive: true, value: { p1: { allNodes: { name: { q: 'example' } } } } })
  })

  test('is sent when the page is left, hidden first', async () => {
    const { result } = hook()
    act(() => result.current.setColumnFilter('name', contains('example')))
    const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')
    try {
      document.dispatchEvent(new Event('visibilitychange'))
      window.dispatchEvent(new Event('pagehide'))
    } finally {
      visibility.mockRestore()
    }

    expect(tableFilterPatches()).toHaveLength(1)
    expect(tableFilterPatches()[0]).toMatchObject({ keepalive: true, value: { p1: { allNodes: { name: { q: 'example' } } } } })
  })

  test('is sent when the page is left without turning hidden', async () => {
    const { result } = hook()
    act(() => result.current.setColumnFilter('name', contains('example')))
    window.dispatchEvent(new Event('pagehide'))

    expect(tableFilterPatches()).toHaveLength(1)
    expect(tableFilterPatches()[0]).toMatchObject({ keepalive: true, value: { p1: { allNodes: { name: { q: 'example' } } } } })
  })
})
