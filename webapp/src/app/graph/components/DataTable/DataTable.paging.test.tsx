/**
 * TABLE-9 on All Nodes: the table went back to page 1 on every graph refetch (TanStack's
 * autoResetPageIndex), so a page read during a running scan kept jumping away. A refetch keeps
 * the page now; a refetch that leaves fewer pages lands on the last one; a new search, sort or
 * column filter starts from the first page; an expanded row stays on its node when a refetch
 * shifts the rows.
 *
 * Run: npx vitest run src/app/graph/components/DataTable/DataTable.paging.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen, fireEvent, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { DataTable } from './DataTable'
import { useTableData } from '../../hooks/useTableData'
import type { GraphData } from '../../types'

const client = () => new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
let qc = client()
function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

/** `count` subdomains of example.com, newest first by `updated_at`, so the order is known. */
function graph(count: number, firstId = 0): GraphData {
  return {
    nodes: Array.from({ length: count }, (_, i) => ({
      id: `n${firstId + i}`,
      name: `h${firstId + i}.example.com`,
      type: 'Subdomain',
      properties: { updated_at: new Date(Date.UTC(2026, 0, 1) - (firstId + i) * 60_000).toISOString() },
    })),
    links: [],
    projectId: 'p1',
  }
}

function Harness({ data, search = '' }: { data: GraphData; search?: string }) {
  const rows = useTableData(data)
  return (
    <DataTable
      data={data} isLoading={false} error={null} rows={rows}
      globalFilter={search} onGlobalFilterChange={() => {}} projectId="p1"
    />
  )
}

/** "Page n of m", without the row count beside it. */
const pageLabel = () => /Page \d+ of \d+/.exec(screen.getByText(/^Page \d+ of \d+/).textContent ?? '')?.[0]

beforeEach(() => {
  qc = client()
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('the All Nodes page', () => {
  test('stays where it was through a graph refetch with the same rows', async () => {
    const { rerender } = render(<Harness data={graph(120)} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(pageLabel()).toBe('Page 2 of 3')

    // A refetch: a new response object, the same nodes. TanStack queues its reset, so the
    // queue is let run before reading the page.
    await act(async () => { rerender(<Harness data={graph(120)} />) })
    expect(pageLabel()).toBe('Page 2 of 3')
    await act(async () => { rerender(<Harness data={graph(121)} />) })
    expect(pageLabel()).toBe('Page 2 of 3')
  })

  test('lands on the last page when a refetch leaves fewer pages, never on an empty one', () => {
    const { rerender, container } = render(<Harness data={graph(120)} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Last page'))
    expect(pageLabel()).toBe('Page 3 of 3')

    rerender(<Harness data={graph(60)} />)
    expect(pageLabel()).toBe('Page 2 of 2')
    expect(container.querySelectorAll('tbody tr').length).toBe(10)
  })

  test('starts from the first page on a new search', () => {
    const { rerender } = render(<Harness data={graph(120)} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(pageLabel()).toBe('Page 2 of 3')

    rerender(<Harness data={graph(120)} search="h1" />)
    expect(pageLabel()).toBe('Page 1 of 1')
  })

  test('starts from the first page on a new sort', () => {
    const { container } = render(<Harness data={graph(120)} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(pageLabel()).toBe('Page 2 of 3')

    const nameHeader = [...container.querySelectorAll('thead th')].find(th => th.textContent === 'Name')!
    fireEvent.click(nameHeader)
    expect(pageLabel()).toBe('Page 1 of 3')
  })

  test('an expanded row stays on its node when a refetch shifts the rows', () => {
    const { rerender, container } = render(<Harness data={graph(5, 1)} />, { wrapper })
    // Newest first: h1 leads. Open it.
    fireEvent.click(screen.getAllByLabelText('Expand row')[0])
    const expandedName = () => container.querySelector('tr[class*="trExpanded"] td:nth-child(4)')?.textContent
    expect(expandedName()).toBe('h1.example.com')

    // A newer node arrives ahead of it; by index the expansion would move to the new one.
    rerender(<Harness data={graph(6, 0)} />)
    expect(expandedName()).toBe('h1.example.com')
  })
})
