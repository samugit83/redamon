/**
 * TABLE-16 / NEW-TABLE-3: the All Nodes search lives in a store the view tabs and the table read,
 * not in GraphPage: a keystroke re-renders the tabs and the table, never the page. The table reports
 * what it shows after its search, column filters and sort, and the tabs' counter and the export
 * follow it; before the table's code has loaded, both fall back to the rows the search matches.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/allNodesView.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, fireEvent, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { useEffect, type ReactNode } from 'react'
import type { TableRow } from './hooks/useTableData'
import type { ShownRows } from './allNodesView'

const tabs = vi.hoisted(() => ({ renders: 0, filteredRows: undefined as number | undefined }))
vi.mock('./components/ViewTabs', () => ({
  ViewTabs: ({ globalFilter, onGlobalFilterChange, filteredRows }: {
    globalFilter?: string; onGlobalFilterChange?: (v: string) => void; filteredRows?: number
  }) => {
    tabs.renders++
    tabs.filteredRows = filteredRows
    return <input aria-label="Search nodes" value={globalFilter ?? ''} onChange={e => onGlobalFilterChange?.(e.target.value)} />
  },
}))
vi.mock('./hooks/useUnseenCounts', () => ({ useUnseenCounts: () => ({ counts: {}, total: 0, markSeen: () => {} }) }))
vi.mock('@/hooks/useActiveSessions', () => ({ useActiveSessions: () => ({ totalCount: 0, jobs: [] }) }))
const table = vi.hoisted(() => ({ renders: 0, filter: '' }))
vi.mock('./components/DataTable/DataTable', () => ({
  DataTable: ({ globalFilter, rows, onShownRows }: {
    globalFilter: string; rows: TableRow[]; onShownRows?: (s: ShownRows | null) => void
  }) => {
    table.renders++
    table.filter = globalFilter
    // A stand-in for the table's column filter: it shows only the Subdomain rows the search matches.
    const shown = rows.filter(r => r.node.type === 'Subdomain' && r.node.name.includes(globalFilter)).reverse()
    useEffect(() => {
      onShownRows?.({ count: shown.length, read: () => shown })
      return () => onShownRows?.(null)
    })
    return <p>{globalFilter}</p>
  },
}))

import { AllNodesView, useAllNodesViewStore } from './allNodesView'
import { LiveViewTabs } from './components/LiveViewTabs/LiveViewTabs'
import { AllNodesTable } from './components/AllNodesTable/AllNodesTable'

const row = (id: string, name: string, type: string) =>
  ({ node: { id, name, type, properties: {} }, connectionsIn: [], connectionsOut: [] }) as unknown as TableRow
const ROWS = [row('1', 'a.example.com', 'Subdomain'), row('2', 'b.example.com', 'Subdomain'), row('3', 'a-ip', 'IP')]

let qc: QueryClient
const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>
beforeEach(() => {
  qc = new QueryClient()
  tabs.renders = 0
  table.renders = 0
})
afterEach(cleanup)

const onView = () => {}

describe('typing in the All Nodes search', () => {
  test('re-renders the tabs and the table, not the page', () => {
    let pageRenders = 0
    let store: AllNodesView | null = null
    function Page() {
      pageRenders++
      const view = useAllNodesViewStore()
      store = view
      return (
        <>
          <LiveViewTabs projectId="p1" afterGraphReady={false} activeView="table" tableViewMode="all" onViewChange={onView}
            allNodesView={view} allNodesRows={ROWS} totalRows={ROWS.length} />
          <AllNodesTable data={undefined} isLoading={false} error={null} rows={ROWS} projectId="p1" view={view} />
        </>
      )
    }
    render(<Page />, { wrapper })
    const pageBefore = pageRenders
    const tableBefore = table.renders

    fireEvent.change(screen.getByLabelText('Search nodes'), { target: { value: 'a.' } })
    expect(table.filter).toBe('a.')
    expect(screen.getByLabelText('Search nodes')).toHaveValue('a.')
    expect(table.renders).toBeGreaterThan(tableBefore)
    expect(pageRenders).toBe(pageBefore)

    // The counter and the export follow what the table shows (its column filter too).
    expect(tabs.filteredRows).toBe(1)
    expect(store!.exportRows(ROWS).map(r => r.node.id)).toEqual(['1'])
  })

  test('before the table is mounted, the counter and the export use the search alone', () => {
    const view = new AllNodesView()
    render(
      <LiveViewTabs projectId="p1" afterGraphReady={false} activeView="table" tableViewMode="all" onViewChange={onView}
        allNodesView={view} allNodesRows={ROWS} totalRows={ROWS.length} />,
      { wrapper },
    )
    act(() => view.setSearch('A-'))
    expect(tabs.filteredRows).toBe(1)
    expect(view.exportRows(ROWS).map(r => r.node.id)).toEqual(['3'])
    act(() => view.setSearch(''))
    expect(view.exportRows(ROWS)).toHaveLength(3)
  })

  test('GraphPage holds no search state of its own', () => {
    const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')
    expect(pageSrc).not.toMatch(/\bglobalFilter\b/)
    expect(pageSrc).toContain('const allNodesView = useAllNodesViewStore()')
    expect(pageSrc).toMatch(/exportToCsv\(allNodesView\.exportRows\(effectiveTableRows\)\)/)
  })
})
