/**
 * All Nodes filters its rows at the deferred search and column filters: the keystroke commits
 * first with the rows as they were, and the filtered rows follow in a second, interruptible
 * render. Typing therefore never waits for a pass over a big graph.
 *
 * Each commit is observed through a Profiler, which reads the row counter as that commit left it.
 *
 * Run: npx vitest run src/app/graph/components/DataTable/DataTable.deferred.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen, fireEvent, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Profiler, type ReactNode } from 'react'

import { DataTable } from './DataTable'
import { useTableData } from '../../hooks/useTableData'
import type { GraphData } from '../../types'

let qc: QueryClient
function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const ROWS = 300

const DATA: GraphData = {
  nodes: Array.from({ length: ROWS }, (_, i) => ({
    id: `n${i}`, name: `h${i}.example.com`, type: 'Subdomain', properties: { name: `h${i}.example.com` },
  })),
  links: [],
  projectId: 'p1',
}

/** The "(n rows)" counter as each commit left it. */
const commits: number[] = []
const rowCount = () => Number(/\((\d+) rows\)/.exec(document.body.textContent ?? '')?.[1])

function Harness({ search }: { search: string }) {
  const rows = useTableData(DATA)
  return (
    <Profiler id="all-nodes" onRender={() => commits.push(rowCount())}>
      <DataTable
        data={DATA} isLoading={false} error={null} rows={rows}
        globalFilter={search} onGlobalFilterChange={() => {}} projectId="p1"
      />
    </Profiler>
  )
}

beforeEach(() => {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  commits.length = 0
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('All Nodes deferred filtering', () => {
  test('a search keystroke commits with the old rows first, then filters', async () => {
    const { rerender } = render(<Harness search="" />, { wrapper })
    commits.length = 0

    // h29 and h290..h299.
    await act(async () => { rerender(<Harness search="h29" />) })
    expect(commits[0]).toBe(ROWS)
    expect(commits.at(-1)).toBe(11)
    expect(rowCount()).toBe(11)
  })

  test('a keystroke in a column\'s text filter shows in its box before the rows narrow', async () => {
    render(<Harness search="" />, { wrapper })
    fireEvent.click(await screen.findByRole('button', { name: /^Filters/i }))
    const header = screen.getByRole('button', { name: /^Filter by Name( \(active\))?$/ })
    if (header.getAttribute('aria-expanded') === 'false') fireEvent.click(header)
    const box = screen.getByLabelText('Text filter for Name') as HTMLInputElement
    commits.length = 0

    await act(async () => { fireEvent.change(box, { target: { value: 'h29' } }) })
    expect(box.value).toBe('h29')
    expect(commits[0]).toBe(ROWS)
    expect(commits.at(-1)).toBe(11)
  })
})
