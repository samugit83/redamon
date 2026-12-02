/**
 * All Nodes computes a row's sort key and search text once per row set (TABLE-4, TABLE-2).
 *
 * The Updated comparator parsed up to four date properties per side on every comparison, and the
 * search lowercased each row's name and type once per column on every keystroke. Both now read a
 * key cached per row object, so a keystroke or a sort click does no per-row parsing. The reads
 * are counted on the node objects themselves, and the order and filtering are checked across
 * pages, because a cached key that went stale would sort or filter wrongly.
 *
 * Run: npx vitest run src/app/graph/components/DataTable/DataTable.sortKeys.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { DataTable } from './DataTable'
import { useTableData } from '../../hooks/useTableData'
import type { GraphData } from '../../types'

let qc: QueryClient
function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const reads = { updatedAt: 0, name: 0 }

/** Node i was written at minute (7·i mod count): a permutation, so no order is insertion order. */
const minuteOf = (i: number, count: number) => (i * 7) % count

/** A Cypher `datetime()` as it survives the JSON trip from /api/graph. */
function temporal(minute: number) {
  const int = (n: number) => ({ low: n, high: 0 })
  return { year: int(2026), month: int(1), day: int(1), hour: int(Math.floor(minute / 60)), minute: int(minute % 60), second: int(0) }
}

/**
 * `count` hosts of example.com. Every odd node is an IP, every even one a Subdomain, to give the
 * type search something to tell apart.
 */
function graph(count: number): GraphData {
  return {
    nodes: Array.from({ length: count }, (_, i) => {
      const properties = new Proxy({ updated_at: temporal(minuteOf(i, count)) as unknown }, {
        get(target, key) {
          if (key === 'updated_at') reads.updatedAt++
          return Reflect.get(target, key)
        },
      })
      const node = { id: `n${i}`, name: `h${i}.example.com`, type: i % 2 ? 'IP' : 'Subdomain', properties }
      return new Proxy(node, {
        get(target, key) {
          if (key === 'name') reads.name++
          return Reflect.get(target, key)
        },
      })
    }),
    links: [],
    projectId: 'p1',
  }
}

function Harness({ data, search }: { data: GraphData; search: string }) {
  const rows = useTableData(data)
  return (
    <DataTable
      data={data} isLoading={false} error={null} rows={rows}
      globalFilter={search} onGlobalFilterChange={() => {}} projectId="p1"
    />
  )
}

/** Columns are [expand, Node ID, Type, Name, ...]. */
const names = (container: HTMLElement) => [...container.querySelectorAll('tbody tr')]
  .map(r => r.querySelectorAll('td')[3]?.textContent ?? '')
const idOf = (name: string) => Number(/h(\d+)/.exec(name)![1])
/** The ids, newest write first. */
const newestFirst = (ids: number[]) => [...ids].sort((a, b) => minuteOf(b, ROWS) - minuteOf(a, ROWS))
const ALL_IDS = Array.from({ length: 300 }, (_, i) => i)
const rowCount = () => Number(/\((\d+) rows\)/.exec(screen.getByText(/\(\d+ rows\)/).textContent ?? '')?.[1])
const updatedHeader = (container: HTMLElement) =>
  [...container.querySelectorAll('thead th')].find(th => th.textContent === 'Updated')!

beforeEach(() => {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  reads.updatedAt = 0
  reads.name = 0
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const ROWS = 300

describe('All Nodes sort and search keys', () => {
  test('a keystroke and a sort click parse no dates', () => {
    const data = graph(ROWS)
    const { rerender, container } = render(<Harness data={data} search="" />, { wrapper })
    reads.updatedAt = 0

    for (const search of ['h', 'h1', 'h']) rerender(<Harness data={data} search={search} />)
    fireEvent.click(updatedHeader(container))
    fireEvent.click(updatedHeader(container))

    // Up to eight reads per comparison before: thousands for 300 rows.
    expect(reads.updatedAt).toBe(0)
  })

  test('the search reads each row\'s name once per row set, not once per keystroke', () => {
    const data = graph(ROWS)
    const { rerender } = render(<Harness data={data} search="" />, { wrapper })
    // Searches that match no row, so no cell on screen reads a name either.
    rerender(<Harness data={data} search="z" />)
    reads.name = 0

    for (const search of ['zz', 'zzz', 'zy', 'nothing']) rerender(<Harness data={data} search={search} />)

    // Once per row per column per keystroke before: thousands for 300 rows.
    expect(reads.name).toBe(0)
  })

  test('the search matches the name or the type, in any case, and keeps the sort', () => {
    const data = graph(ROWS)
    const { rerender, container } = render(<Harness data={data} search="" />, { wrapper })

    rerender(<Harness data={data} search="H29" />)
    // h29 and h290..h299.
    expect(rowCount()).toBe(11)
    expect(names(container).map(idOf)).toEqual(newestFirst([29, 290, 291, 292, 293, 294, 295, 296, 297, 298, 299]))

    rerender(<Harness data={data} search="ip" />)
    expect(rowCount()).toBe(ROWS / 2)
    expect(names(container).map(idOf)).toEqual(newestFirst(ALL_IDS.filter(i => i % 2 === 1)).slice(0, 50))
  })

  test('the Updated sort is right on every page, in both directions', () => {
    const data = graph(ROWS)
    const { container } = render(<Harness data={data} search="" />, { wrapper })
    const ids = () => names(container).map(idOf)
    const desc = newestFirst(ALL_IDS)

    expect(ids()).toEqual(desc.slice(0, 50))
    fireEvent.click(screen.getByLabelText('Next page'))
    expect(ids()).toEqual(desc.slice(50, 100))

    // Reversing starts from the first page, oldest first.
    fireEvent.click(updatedHeader(container))
    const asc = [...desc].reverse()
    expect(ids()).toEqual(asc.slice(0, 50))
    fireEvent.click(screen.getByLabelText('Last page'))
    expect(ids()).toEqual(asc.slice(250, 300))
  })

  test('a refetch with changed dates sorts by the new ones', () => {
    const { rerender, container } = render(<Harness data={graph(ROWS)} search="" />, { wrapper })
    expect(idOf(names(container)[0])).toBe(newestFirst(ALL_IDS)[0])

    // The next read: h0 was written again and is now the newest.
    const next = graph(ROWS)
    ;(next.nodes[0].properties as Record<string, unknown>).updated_at = '2027-01-01T00:00:00Z'
    rerender(<Harness data={next} search="" />)
    expect(names(container)[0]).toBe('h0.example.com')
  })
})
