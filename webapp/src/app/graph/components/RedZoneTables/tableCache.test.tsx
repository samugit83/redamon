/**
 * TABLE-1, TABLE-7: the RedZone, AI and Supply-Chain sheets read through one cached query per
 * project and route. A tab switch draws the cached rows at once and asks again behind them (a
 * scan, an agent or MCP writes the graph without telling this tab), a project switch never shows
 * the previous project's rows (nor its late answer), a read behind rows already shown keeps them
 * on screen, and a mute reaches every sheet, mounted or not.
 *
 * Run: npx vitest run src/app/graph/components/RedZoneTables/tableCache.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

vi.mock('../MuteNode', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../MuteNode')>()),
  MuteNodeButton: () => null,
}))

import { MuteNodeProvider, useMuteNodeContext } from '../MuteNode'
import { STALE_TIME } from '@/lib/queryKeys'
import { useRedZoneTable } from './useRedZoneTable'
import { useInvalidateGraphTables } from './tableCache'
import { TakeoverTable } from './TakeoverTable'

const row = (id: string, hostname: string) => ({
  nodeId: id, id, foundBy: 'takeover scan', hostname, parentType: 'Subdomain',
  cnameTarget: 'pages.example.net', provider: 'github', method: 'cname', verdict: 'likely',
  outcome: null, confidence: 80, severity: 'high', sources: ['baddns'], confirmationCount: 1,
  evidence: null, firstSeen: null, lastSeen: null, detectedAt: null, updatedAt: null,
})

const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

type Answer = () => Response | Promise<Response>
/** Each project's next answer; the last one is kept for every later read. */
let answers: Record<string, Answer[]>
let fetchMock: ReturnType<typeof vi.fn>

function answer(project: string, ...next: Answer[]) {
  answers[project] = next
}
const tableReads = (project?: string) =>
  fetchMock.mock.calls
    .map(c => String(c[0]))
    .filter(u => u.includes('/api/analytics/redzone/') && (!project || u.includes(`projectId=${project}`))).length

beforeEach(() => {
  answers = {}
  fetchMock = vi.fn(async (url: string | URL | Request) => {
    const u = String(url)
    const m = /\/api\/analytics\/redzone\/\w+\?projectId=([^&]+)/.exec(u)
    if (!m) return json({})
    const queue = answers[m[1]] ?? []
    const next = queue.length > 1 ? queue.shift()! : queue[0]
    return next ? next() : json({ rows: [] })
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

function newClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } })
}
function wrapperFor(client: QueryClient) {
  return ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
}
function held() {
  let release: (r: Response) => void = () => {}
  const promise = new Promise<Response>(r => { release = r })
  return { answer: () => promise, release: (r: Response) => release(r) }
}

describe('a tab switch', () => {
  test('inside the Heavy staleTime draws the cached rows at once and asks again behind them', async () => {
    const reread = held()
    answer('p1', () => json({ rows: [row('1', 'a.example.com')] }), reread.answer)
    const client = newClient()
    const first = renderHook(() => useRedZoneTable('takeover', 'p1'), { wrapper: wrapperFor(client) })
    await waitFor(() => expect(first.result.current.data?.rows).toHaveLength(1))
    first.unmount()

    const back = renderHook(() => useRedZoneTable('takeover', 'p1'), { wrapper: wrapperFor(client) })
    expect(back.result.current.isLoading).toBe(false)
    expect(back.result.current.data?.rows).toHaveLength(1)
    await waitFor(() => expect(tableReads()).toBe(2))
    expect(back.result.current.data?.rows[0]).toMatchObject({ hostname: 'a.example.com' })

    await act(async () => { reread.release(json({ rows: [row('2', 'b.example.com')] })) })
    await waitFor(() => expect(back.result.current.data?.rows[0]).toMatchObject({ hostname: 'b.example.com' }))
  })

  test('past the Heavy staleTime reads again, behind the rows already on screen', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    answer('p1', () => json({ rows: [row('1', 'a.example.com')] }), () => json({ rows: [row('2', 'b.example.com')] }))
    const client = newClient()
    const first = renderHook(() => useRedZoneTable('takeover', 'p1'), { wrapper: wrapperFor(client) })
    await waitFor(() => expect(first.result.current.data?.rows).toHaveLength(1))
    first.unmount()

    vi.setSystemTime(Date.now() + STALE_TIME.heavy + 1_000)
    const back = renderHook(() => useRedZoneTable('takeover', 'p1'), { wrapper: wrapperFor(client) })
    expect(back.result.current.isLoading).toBe(false)
    expect(back.result.current.data?.rows[0]).toMatchObject({ hostname: 'a.example.com' })
    await waitFor(() => expect(back.result.current.data?.rows[0]).toMatchObject({ hostname: 'b.example.com' }))
    expect(tableReads()).toBe(2)
  })
})

describe('a project switch', () => {
  test("shows no row of the previous project while the new one's are read", async () => {
    const b = held()
    answer('p1', () => json({ rows: [row('1', 'a.example.com')] }))
    answer('p2', b.answer)
    const { result, rerender } = renderHook(
      ({ projectId }) => useRedZoneTable<ReturnType<typeof row>>('takeover', projectId),
      { wrapper: wrapperFor(newClient()), initialProps: { projectId: 'p1' } },
    )
    await waitFor(() => expect(result.current.data?.rows).toHaveLength(1))

    rerender({ projectId: 'p2' })
    expect(result.current.data).toBeNull()
    expect(result.current.isLoading).toBe(true)

    await act(async () => { b.release(json({ rows: [row('2', 'b.example.com')] })) })
    await waitFor(() => expect(result.current.data?.rows[0]?.hostname).toBe('b.example.com'))
  })

  test("the previous project's late answer is aborted and never shown", async () => {
    const a = held()
    answer('p1', a.answer)
    answer('p2', () => json({ rows: [row('2', 'b.example.com')] }))
    const { result, rerender } = renderHook(
      ({ projectId }) => useRedZoneTable<ReturnType<typeof row>>('takeover', projectId),
      { wrapper: wrapperFor(newClient()), initialProps: { projectId: 'p1' } },
    )
    await waitFor(() => expect(tableReads('p1')).toBe(1))
    const signal = (fetchMock.mock.calls[0][1] as RequestInit).signal!

    rerender({ projectId: 'p2' })
    await waitFor(() => expect(result.current.data?.rows[0]?.hostname).toBe('b.example.com'))
    expect(signal.aborted).toBe(true)

    await act(async () => { a.release(json({ rows: [row('1', 'a.example.com')] })) })
    await act(async () => { await new Promise(r => setTimeout(r, 10)) })
    expect(result.current.data?.rows.map(r => r.hostname)).toEqual(['b.example.com'])
  })
})

/** The page's wiring: a mute tells the provider, whose onGraphChanged invalidates every table. */
function Page({ projectId, showTable }: { projectId: string; showTable: boolean }) {
  const invalidate = useInvalidateGraphTables(projectId)
  return (
    <MuteNodeProvider projectId={projectId} readOnly={false} onGraphChanged={invalidate}>
      <MuteSomething />
      {showTable && <TakeoverTable projectId={projectId} />}
    </MuteNodeProvider>
  )
}
function MuteSomething() {
  const { notifyMuted } = useMuteNodeContext()
  return <button onClick={notifyMuted}>muted elsewhere</button>
}

describe('the rows on screen', () => {
  test('stay through a read behind them, with no spinner, and a mute drops the muted row', async () => {
    const reread = held()
    answer('p1', () => json({ rows: [row('1', 'a.example.com'), row('2', 'b.example.com')] }), reread.answer)
    const client = newClient()
    render(<Page projectId="p1" showTable />, { wrapper: wrapperFor(client) })
    expect(await screen.findByText('a.example.com')).toBeInTheDocument()

    fireEvent.click(screen.getByText('muted elsewhere'))
    await waitFor(() => expect(tableReads()).toBe(2))
    expect(screen.queryByText('Loading...')).toBeNull()
    expect(screen.getByText('a.example.com')).toBeInTheDocument()

    await act(async () => { reread.release(json({ rows: [row('2', 'b.example.com')] })) })
    await waitFor(() => expect(screen.queryByText('a.example.com')).toBeNull())
    expect(screen.getByText('b.example.com')).toBeInTheDocument()
  })

  test('a mute made while the sheet is not shown reaches it when it is shown again', async () => {
    answer('p1', () => json({ rows: [row('1', 'a.example.com')] }), () => json({ rows: [] }))
    const client = newClient()
    const { rerender } = render(<Page projectId="p1" showTable />, { wrapper: wrapperFor(client) })
    expect(await screen.findByText('a.example.com')).toBeInTheDocument()

    rerender(<Page projectId="p1" showTable={false} />)
    fireEvent.click(screen.getByText('muted elsewhere'))
    await act(async () => { await new Promise(r => setTimeout(r, 10)) })
    expect(tableReads()).toBe(1)

    rerender(<Page projectId="p1" showTable />)
    await waitFor(() => expect(screen.queryByText('a.example.com')).toBeNull())
    expect(tableReads()).toBe(2)
  })
})
