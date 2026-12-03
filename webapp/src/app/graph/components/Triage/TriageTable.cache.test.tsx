/**
 * TABLE-17: the Priority Board loaded on every visit with no cache. It is one query per project
 * and server filter now: coming back to the tab draws the cached board at once and asks again
 * behind it (a triage run or a verdict from MCP changes it unseen), a project switch shows none of
 * the previous project's findings, a filter change keeps the rows on screen, and a mute on the
 * board drops the row in place while every other table of the project is marked stale.
 *
 * Read-only on the triage model: nothing here writes or computes a score.
 *
 * Run: npx vitest run src/app/graph/components/Triage/TriageTable.cache.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, fireEvent, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

const mockDangerConfirm = vi.fn()

vi.mock('@/components/ui', () => ({
  useAlertModal: () => ({ alertError: vi.fn(), dangerConfirm: mockDangerConfirm }),
  useToast: () => ({ success: vi.fn(), error: vi.fn(), info: vi.fn(), addToast: vi.fn() }),
  WikiInfoButton: () => null,
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))
const run = vi.hoisted(() => ({ status: 'idle' }))
vi.mock('@/hooks/useCypherFixTriageWS', () => ({
  useCypherFixTriageWS: () => ({
    status: run.status, currentPhase: null, progress: null, findings: [],
    error: null, thinking: '', startTriage: vi.fn(), stopTriage: vi.fn(), disconnect: vi.fn(),
  }),
}))
vi.mock('@/components/triage/TriageRunButton', () => ({ TriageRunButton: () => null, default: () => null }))
vi.mock('../CypherFixTab/TriageProgress/TriageProgress', () => ({ TriageProgress: () => null, PHASE_LABELS: {} }))

import { projectKeys } from '@/lib/queryKeys'
import { TriageTable } from './TriageTable'

const finding = (id: string, name: string) => ({
  id, label: 'Vulnerability', name, severity: 'high', source: 'nuclei', section: 0,
  triage_state: 'open', triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
  triage_priority_score: 50, triage_tier: 'T2', triage_factors: null, triage_signals: [],
  triage_source: null, triage_ai_verdict: null, triage_run_id: 'run-1',
})

const reply = (body: unknown) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) })

/** The board's answer per project; a function answer can be held back by the test. */
let boards: Record<string, () => Promise<unknown>>
let fetchMock: ReturnType<typeof vi.fn>
const boardReads = () => fetchMock.mock.calls.filter(c => String(c[0]).includes('/api/triage/findings'))

beforeEach(() => {
  boards = {}
  run.status = 'idle'
  fetchMock = vi.fn((url: string) => {
    if (url.includes('/api/triage/mute')) return reply({ muted: true, label: 'Vulnerability' })
    if (url.includes('/api/triage/verdict')) {
      return reply({ updated: true, rescored: true, row: { ...finding('f1', 'Missing header'), triage_status: 'confirmed', triage_source: 'human' } })
    }
    const m = /\/api\/triage\/findings\?projectId=([^&]+)/.exec(url)
    if (m && boards[m[1]]) return boards[m[1]]()
    return reply({ findings: [], total: 0 })
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return { client, wrapper }
}
function held() {
  let release: (body: unknown) => void = () => {}
  const promise = new Promise<unknown>(r => { release = body => r({ ok: true, status: 200, json: () => Promise.resolve(body) }) })
  return { answer: () => promise, release }
}

describe('the Priority Board cache', () => {
  test('coming back to the tab draws the cached board at once and asks again behind it', async () => {
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header')], total: 1 })
    const { wrapper } = setup()
    const first = render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()
    first.unmount()

    const reread = held()
    boards.p1 = reread.answer
    render(<TriageTable projectId="p1" />, { wrapper })
    expect(screen.getByText('Missing header')).toBeInTheDocument()
    expect(screen.queryByText(/Loading findings/)).toBeNull()
    await waitFor(() => expect(boardReads()).toHaveLength(2))
    expect(screen.getByText('Missing header')).toBeInTheDocument()

    // A verdict made elsewhere (MCP, another tab) while the board was not shown.
    await act(async () => { reread.release({ findings: [finding('f2', 'Open redirect')], total: 1 }) })
    await waitFor(() => expect(screen.queryByText('Missing header')).toBeNull())
    expect(screen.getByText('Open redirect')).toBeInTheDocument()
  })

  test("a project switch shows none of the previous project's findings", async () => {
    const b = held()
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header')], total: 1 })
    boards.p2 = b.answer
    const { wrapper } = setup()
    const { rerender } = render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()

    rerender(<TriageTable projectId="p2" />)
    expect(screen.queryByText('Missing header')).toBeNull()
    expect(screen.getByText(/Loading findings/)).toBeInTheDocument()

    await act(async () => { b.release({ findings: [finding('f2', 'Open redirect')], total: 1 }) })
    expect(await screen.findByText('Open redirect')).toBeInTheDocument()
  })

  test('a server filter keeps the rows on screen until its own arrive', async () => {
    const filtered = held()
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header'), finding('f2', 'Open redirect')], total: 2 })
    const { wrapper } = setup()
    render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()

    boards.p1 = filtered.answer
    fireEvent.change(screen.getByLabelText('Decided by'), { target: { value: 'decidedBy:person' } })
    await waitFor(() => expect(boardReads().some(c => String(c[0]).includes('decidedBy=person'))).toBe(true))
    expect(screen.queryByText(/Loading findings/)).toBeNull()
    expect(screen.getByText('Missing header')).toBeInTheDocument()

    await act(async () => { filtered.release({ findings: [finding('f2', 'Open redirect')], total: 1 }) })
    await waitFor(() => expect(screen.queryByText('Missing header')).toBeNull())
    expect(screen.getByText('Open redirect')).toBeInTheDocument()
  })

  test('a mute drops the row without reading the board again, and marks the other tables stale', async () => {
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header'), finding('f2', 'Open redirect')], total: 2 })
    mockDangerConfirm.mockResolvedValue(true)
    const { client, wrapper } = setup()
    client.setQueryData(projectKeys.redzone('p1', 'takeover'), { rows: [] })
    seedReadsOfTheGraph(client)
    render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()

    fireEvent.click(screen.getAllByTitle(/Hide this finding/)[0])
    await waitFor(() => expect(screen.queryByText('Missing header')).toBeNull())
    expect(screen.getByText('Open redirect')).toBeInTheDocument()
    expect(boardReads()).toHaveLength(1)
    expect(client.getQueryState(projectKeys.redzone('p1', 'takeover'))?.isInvalidated).toBe(true)
    expect(client.getQueryState(projectKeys.table('p1', 'triage', 'all'))?.isInvalidated).toBe(false)
    expectGraphAndInsightsStale(client)
  })
})

/** The map's live graph, a saved version of it, and Insights' reads of this project and another. */
function seedReadsOfTheGraph(client: QueryClient) {
  client.setQueryData(projectKeys.graph('p1'), { nodes: [], links: [] })
  client.setQueryData(projectKeys.graph('p1', 'v1'), { nodes: [], links: [] })
  client.setQueryData(['insights-v2', 'summary', 'p1'], {})
  client.setQueryData(['insights-v2', 'triage-findings', 'p1'], {})
  client.setQueryData(['insights-v2', 'summary', 'p2'], {})
}
function expectGraphAndInsightsStale(client: QueryClient) {
  expect(client.getQueryState(projectKeys.graph('p1'))?.isInvalidated).toBe(true)
  expect(client.getQueryState(['insights-v2', 'summary', 'p1'])?.isInvalidated).toBe(true)
  expect(client.getQueryState(['insights-v2', 'triage-findings', 'p1'])?.isInvalidated).toBe(true)
  // A saved version never changes, and another project's Insights are not this write's.
  expect(client.getQueryState(projectKeys.graph('p1', 'v1'))?.isInvalidated).toBe(false)
  expect(client.getQueryState(['insights-v2', 'summary', 'p2'])?.isInvalidated).toBe(false)
}

/**
 * Freshness audit: a mute, a verdict and a run's end refreshed the board only. The node drawer
 * reads a finding's disposition from the graph map, and Insights counts the board's decisions,
 * so both kept the state from before until they happened to read again.
 */
describe('a write on the board reaches the map and Insights', () => {
  test('a verdict patches its row in place, and marks the map, Insights and every other table stale', async () => {
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header')], total: 1 })
    const { client, wrapper } = setup()
    client.setQueryData(projectKeys.redzone('p1', 'takeover'), { rows: [] })
    client.setQueryData(projectKeys.table('p1', 'triage', 'decidedBy:person'), { findings: [], total: 0 })
    seedReadsOfTheGraph(client)
    render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()

    fireEvent.click(screen.getByTitle(/^Mark this real/))
    await waitFor(() => expect(fetchMock.mock.calls.some(c => String(c[0]).includes('/api/triage/verdict'))).toBe(true))
    await waitFor(() => expectGraphAndInsightsStale(client))
    expect(boardReads()).toHaveLength(1)
    expect(client.getQueryState(projectKeys.table('p1', 'triage', 'all'))?.isInvalidated).toBe(false)
    expect(client.getQueryState(projectKeys.table('p1', 'triage', 'decidedBy:person'))?.isInvalidated).toBe(true)
    expect(client.getQueryState(projectKeys.redzone('p1', 'takeover'))?.isInvalidated).toBe(true)
  })

  test("a run's end reads the board again, and marks the map, Insights and every other table stale", async () => {
    boards.p1 = () => reply({ findings: [finding('f1', 'Missing header')], total: 1 })
    const { client, wrapper } = setup()
    client.setQueryData(projectKeys.redzone('p1', 'takeover'), { rows: [] })
    seedReadsOfTheGraph(client)
    const { rerender } = render(<TriageTable projectId="p1" />, { wrapper })
    expect(await screen.findByText('Missing header')).toBeInTheDocument()

    run.status = 'running'
    rerender(<TriageTable projectId="p1" />)
    run.status = 'completed'
    rerender(<TriageTable projectId="p1" />)
    await waitFor(() => expect(boardReads()).toHaveLength(2))
    expectGraphAndInsightsStale(client)
    expect(client.getQueryState(projectKeys.redzone('p1', 'takeover'))?.isInvalidated).toBe(true)
  })
})
