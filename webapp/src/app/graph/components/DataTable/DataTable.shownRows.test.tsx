/**
 * NEW-TABLE-3: the page's All Nodes counter and export follow what the table shows. The table
 * reports its rows after the search and the column filters, in its sort and across every page, and
 * reports null when it unmounts.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/DataTable/DataTable.shownRows.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'

import { DataTable } from './DataTable'
import { useTableData, type TableRow } from '../../hooks/useTableData'
import type { GraphData } from '../../types'

const DATA = {
  nodes: [
    { id: '3', name: 'c.example.com', type: 'Domain', properties: {} },
    { id: '1', name: 'a.example.com', type: 'Domain', properties: {} },
    { id: '2', name: '192.0.2.7', type: 'IP', properties: {} },
    { id: '4', name: 'ab.example.com', type: 'Subdomain', properties: {} },
  ],
  links: [],
} as unknown as GraphData

type Shown = { count: number; read: () => TableRow[] } | null

function Harness({ search, onShownRows }: { search: string; onShownRows: (s: Shown) => void }) {
  const rows = useTableData(DATA)
  return (
    <DataTable data={DATA} isLoading={false} error={null} rows={rows} globalFilter={search}
      onGlobalFilterChange={() => {}} projectId="p1" onShownRows={onShownRows} />
  )
}

function wrapper({ children }: { children: ReactNode }) {
  return createElement(QueryClientProvider, { client: new QueryClient({ defaultOptions: { queries: { retry: false } } }) }, children)
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('what All Nodes reports it shows', () => {
  test('the search and a column filter, in the table sort; null once unmounted', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })))
    const reports: Shown[] = []
    const onShownRows = (s: Shown) => { reports.push(s) }
    const { rerender, unmount, container } = render(<Harness search="" onShownRows={onShownRows} />, { wrapper })
    await waitFor(() => expect(reports.at(-1)?.count).toBe(4))

    // Node ID ascending, so the export order is the one on screen.
    fireEvent.click(container.querySelectorAll('thead th')[1])
    rerender(<Harness search="example" onShownRows={onShownRows} />)
    await waitFor(() => expect(reports.at(-1)?.count).toBe(3))
    expect(reports.at(-1)!.read().map(r => r.node.id)).toEqual(['1', '3', '4'])

    fireEvent.click(await screen.findByRole('button', { name: /^Filters/i }))
    const idCard = screen.getByRole('button', { name: /^Filter by Node ID( \(active\))?$/ })
    if (idCard.getAttribute('aria-expanded') === 'false') fireEvent.click(idCard)
    fireEvent.change(screen.getByLabelText('Minimum Node ID'), { target: { value: '2' } })
    await waitFor(() => expect(reports.at(-1)?.count).toBe(2))
    expect(reports.at(-1)!.read().map(r => r.node.id)).toEqual(['3', '4'])

    unmount()
    expect(reports.at(-1)).toBeNull()
  })
})
