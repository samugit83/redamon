/**
 * TABLE-9: the Node Inspector went back to page 1 on every graph refetch (TanStack's
 * autoResetPageIndex), so a page read during a running scan kept jumping away. A refetch keeps
 * the page now; a refetch that leaves fewer pages lands on the last one, and a new search starts
 * from the first page.
 *
 * Run: npx vitest run src/app/graph/components/NodeDetailsTable/NodeDetailsTable.paging.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { NodeDetailsTable } from './NodeDetailsTable'
import type { GraphData } from '../../types'

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

/** `count` subdomains of example.com, one node type, so the pages are 50 rows each. */
function graph(count: number): GraphData {
  return {
    nodes: Array.from({ length: count }, (_, i) => ({
      id: `n${i}`, name: `h${i}.example.com`, type: 'Subdomain', properties: { name: `h${i}.example.com` },
    })),
    links: [],
    projectId: 'p1',
  }
}

/** "Page n of m", without the row count beside it. */
const pageLabel = () => /Page \d+ of \d+/.exec(screen.getByText(/^Page \d+ of \d+$/).textContent ?? '')?.[0]

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('the Node Inspector page', () => {
  test('stays where it was through a graph refetch', () => {
    const { rerender } = render(<NodeDetailsTable data={graph(120)} isLoading={false} error={null} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(pageLabel()).toBe('Page 2 of 3')

    rerender(<NodeDetailsTable data={graph(121)} isLoading={false} error={null} />)
    expect(pageLabel()).toBe('Page 2 of 3')
  })

  test('lands on the last page when a refetch leaves fewer pages, never on an empty one', () => {
    const { rerender, container } = render(<NodeDetailsTable data={graph(120)} isLoading={false} error={null} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Last page'))
    expect(pageLabel()).toBe('Page 3 of 3')

    rerender(<NodeDetailsTable data={graph(60)} isLoading={false} error={null} />)
    expect(pageLabel()).toBe('Page 2 of 2')
    expect(container.querySelectorAll('tbody tr').length).toBeGreaterThan(0)
  })

  test('starts from the first page on a new search', () => {
    render(<NodeDetailsTable data={graph(120)} isLoading={false} error={null} />, { wrapper })
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(pageLabel()).toBe('Page 2 of 3')

    fireEvent.change(screen.getByLabelText('Search nodes'), { target: { value: 'h1' } })
    expect(pageLabel()).toBe('Page 1 of 1')
  })
})
