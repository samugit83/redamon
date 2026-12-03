/**
 * Freshness audit: a scan's log lines and an agent's tool refreshed the graph map only, so a table
 * on screen kept the rows it had before the scan wrote, and a cached one came back with them.
 * Both now reach the map and every table of the project: the table on screen asks again, the
 * others when next shown. During a scan a table read still out is left to finish, or a large
 * sheet would be restarted on every line and never land.
 *
 * Run: npx vitest run src/app/graph/hooks/useGraphRefresh.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { ReactNode } from 'react'

import { projectKeys } from '@/lib/queryKeys'
import { useRedZoneTable } from '../components/RedZoneTables/useRedZoneTable'
import { AGENT_WRITE_TRAILING_MS, SCAN_REFRESH_MS, useGraphRefresh } from './useGraphRefresh'
import { GRAPH_CACHE_TTL_MS } from '@/app/api/graph/config'

const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

let answers: Array<() => Response | Promise<Response>>
let fetchMock: ReturnType<typeof vi.fn>
const tableCalls = () => fetchMock.mock.calls.filter(c => String(c[0]).includes('/api/analytics/redzone/'))

beforeEach(() => {
  answers = []
  fetchMock = vi.fn(async () => {
    const next = answers.length > 1 ? answers.shift()! : answers[0]
    return next ? next() : json({ rows: [] })
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  const refetchGraph = vi.fn()
  const view = renderHook(() => ({
    refresh: useGraphRefresh('p1', refetchGraph),
    table: useRedZoneTable<{ hostname: string }>('takeover', 'p1'),
  }), { wrapper })
  return { client, refetchGraph, ...view }
}
function held() {
  let release: (r: Response) => void = () => {}
  const promise = new Promise<Response>(r => { release = r })
  return { answer: () => promise, release: (r: Response) => release(r) }
}

describe('a scan writing the graph', () => {
  test('its log lines refresh the map and the table on screen, once per burst', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    answers = [() => json({ rows: [{ hostname: 'a.example.com' }] }), () => json({ rows: [{ hostname: 'b.example.com' }] })]
    const { result, refetchGraph, client } = setup()
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('a.example.com'))
    client.setQueryData(projectKeys.redzone('p1', 'dnsRecords'), { rows: [] })

    act(() => {
      result.current.refresh.refreshDuringScan()
      result.current.refresh.refreshDuringScan()
      result.current.refresh.refreshDuringScan()
    })
    expect(refetchGraph).not.toHaveBeenCalled()
    await act(async () => { await vi.advanceTimersByTimeAsync(SCAN_REFRESH_MS) })

    expect(refetchGraph).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('b.example.com'))
    expect(tableCalls()).toHaveLength(2)
    // A sheet not shown reads again when it is.
    expect(client.getQueryState(projectKeys.redzone('p1', 'dnsRecords'))?.isInvalidated).toBe(true)
  })

  test('a table read still out is left to finish, not restarted', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const slow = held()
    answers = [() => json({ rows: [{ hostname: 'a.example.com' }] }), slow.answer, () => json({ rows: [{ hostname: 'c.example.com' }] })]
    const { result } = setup()
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('a.example.com'))

    act(() => { result.current.refresh.refreshDuringScan() })
    await act(async () => { await vi.advanceTimersByTimeAsync(SCAN_REFRESH_MS) })
    await waitFor(() => expect(tableCalls()).toHaveLength(2))
    const signal = (tableCalls()[1][1] as RequestInit).signal!

    act(() => { result.current.refresh.refreshDuringScan() })
    await act(async () => { await vi.advanceTimersByTimeAsync(SCAN_REFRESH_MS) })
    expect(signal.aborted).toBe(false)
    expect(tableCalls()).toHaveLength(2)

    await act(async () => { slow.release(json({ rows: [{ hostname: 'b.example.com' }] })) })
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('b.example.com'))
  })
})

describe('a write that is done (an agent tool, a mute, a deleted node)', () => {
  test('refreshes the map and asks the table on screen again at once', async () => {
    answers = [() => json({ rows: [{ hostname: 'a.example.com' }] }), () => json({ rows: [{ hostname: 'b.example.com' }] })]
    const { result, refetchGraph } = setup()
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('a.example.com'))

    act(() => { result.current.refresh.refetchGraphAndTables() })
    expect(refetchGraph).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('b.example.com'))
  })

  // Insights counts the same graph: a mute made on /graph showed in it only once its 60 s ran out.
  test("marks this project's Insights stale, and no other project's", async () => {
    const { result, client } = setup()
    client.setQueryData(['insights-v2', 'summary', 'p1'], {})
    client.setQueryData(['insights-v2', 'cves', 'p1', 'all', '', 0], {})
    client.setQueryData(['insights-v2', 'summary', 'p2'], {})
    act(() => { result.current.refresh.refetchGraphAndTables() })
    expect(client.getQueryState(['insights-v2', 'summary', 'p1'])?.isInvalidated).toBe(true)
    expect(client.getQueryState(['insights-v2', 'cves', 'p1', 'all', '', 0])?.isInvalidated).toBe(true)
    expect(client.getQueryState(['insights-v2', 'summary', 'p2'])?.isInvalidated).toBe(false)
  })
})

/**
 * The agent writes Neo4j without telling the webapp, and the server serves a project's graph from
 * its cache for GRAPH_CACHE_TTL_MS: the read after the agent's last tool could get the copy from
 * before it, and nothing read again after.
 */
describe("an agent's write", () => {
  test('refreshes the map and the tables at once, and the map once more after the last of a burst', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    answers = [() => json({ rows: [{ hostname: 'a.example.com' }] }), () => json({ rows: [{ hostname: 'b.example.com' }] })]
    const { result, refetchGraph } = setup()
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('a.example.com'))

    act(() => { result.current.refresh.refreshAfterAgentWrite() })
    expect(refetchGraph).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(result.current.table.data?.rows[0]?.hostname).toBe('b.example.com'))

    await act(async () => { await vi.advanceTimersByTimeAsync(AGENT_WRITE_TRAILING_MS / 2) })
    act(() => { result.current.refresh.refreshAfterAgentWrite() })
    expect(refetchGraph).toHaveBeenCalledTimes(2)
    // The first write's trailing read was folded into the second's.
    await act(async () => { await vi.advanceTimersByTimeAsync(AGENT_WRITE_TRAILING_MS - 10) })
    expect(refetchGraph).toHaveBeenCalledTimes(2)
    await act(async () => { await vi.advanceTimersByTimeAsync(20) })
    expect(refetchGraph).toHaveBeenCalledTimes(3)
  })

  test("its trailing read lands after the server's cached copy has expired", () => {
    expect(AGENT_WRITE_TRAILING_MS).toBeGreaterThan(GRAPH_CACHE_TTL_MS)
    expect(AGENT_WRITE_TRAILING_MS - GRAPH_CACHE_TTL_MS).toBeLessThanOrEqual(1_000)
  })

  test('no trailing read is left to fire after the page unmounts', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const { result, refetchGraph, unmount } = setup()
    act(() => { result.current.refresh.refreshAfterAgentWrite() })
    unmount()
    await act(async () => { await vi.advanceTimersByTimeAsync(AGENT_WRITE_TRAILING_MS + 100) })
    expect(refetchGraph).toHaveBeenCalledTimes(1)
  })
})

describe('the page wires it', () => {
  const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')

  test("the scan log drawers' lines refresh the map and the tables, debounced", () => {
    expect(pageSrc).toContain('refreshDuringScan: triggerGraphRefetch,')
    expect(pageSrc.match(/onGraphChanged=\{triggerGraphRefetch\}/g)).toHaveLength(2)
  })

  test("the agent drawer's tool completions refresh the map and the tables, and the map once more", () => {
    expect(pageSrc).toContain('onRefetchGraph={refreshAfterAgentWrite}')
    expect(pageSrc).not.toContain('onRefetchGraph={refetchGraph}')
  })
})
