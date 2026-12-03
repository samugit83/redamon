/**
 * Component test for the Priority Board's factor line (strategy row 10).
 *
 * Run: npx vitest run --no-file-parallelism \
 *   src/app/graph/components/Triage/TriageTable.test.tsx
 *
 * One claim: the evidence behind each factor is reachable from the row. The
 * "real" factor now carries what the operator's own Real / False positive
 * clicks taught it, and a number that moved with no visible reason is one
 * nobody can disagree with.
 */

import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render as rtlRender, screen, cleanup, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactElement, ReactNode } from 'react'

/** The board reads through React Query; each render gets its own cache. */
function render(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return rtlRender(ui, { wrapper })
}

const mockDangerConfirm = vi.fn()
const mockAddToast = vi.fn()
const mockInfoToast = vi.fn()

vi.mock('@/components/ui', () => ({
  useAlertModal: () => ({ alertError: vi.fn(), dangerConfirm: mockDangerConfirm }),
  useToast: () => ({ success: vi.fn(), error: vi.fn(), info: mockInfoToast, addToast: mockAddToast }),
  WikiInfoButton: () => null,
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))
vi.mock('@/hooks/useCypherFixTriageWS', () => ({
  useCypherFixTriageWS: () => ({
    status: 'idle', currentPhase: null, progress: null, findings: [],
    error: null, thinking: '', startTriage: vi.fn(), stopTriage: vi.fn(),
    disconnect: vi.fn(),
  }),
}))
vi.mock('@/components/triage/TriageRunButton', () => ({
  TriageRunButton: () => null,
  default: () => null,
}))
vi.mock('../CypherFixTab/TriageProgress/TriageProgress', () => ({
  TriageProgress: () => null,
  PHASE_LABELS: {},
}))

import { TriageTable } from './TriageTable'

const factors = {
  C: { value: 0.34, evidence: 'detected by nuclei; you judged 2 of 10 of these real' },
  L: { value: 0.5, evidence: 'the misconfiguration class prior' },
  I: { value: 0.45, evidence: 'severity medium' },
  R: { value: 0.8, evidence: 'no reachability evidence either way' },
}

const ranked = {
  id: 'f1', label: 'Vulnerability', name: 'Missing header', severity: 'low',
  source: 'nuclei', section: 0, triage_state: 'open',
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
  triage_priority_score: 34.4, triage_tier: 'T3',
  triage_factors: JSON.stringify(factors), triage_signals: [],
  triage_source: null, triage_ai_verdict: null, triage_run_id: 'run-1',
  triaged_at: '2026-09-12T00:00:00Z',
}

function ok(body: unknown) {
  return Promise.resolve({ ok: true, json: () => Promise.resolve(body) })
}

describe('TriageTable factor line', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn((url: string) =>
      url.includes('/api/triage/muted')
        ? ok({ findings: [] })
        : ok({ findings: [ranked], total: 1 })))
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
  })

  test('the hover carries the reason the real factor moved', async () => {
    render(<TriageTable projectId="p1" />)
    const line = await screen.findByText(/real 34%/)
    expect(line.getAttribute('title')).toContain('you judged 2 of 10')
    // Every factor's evidence is there, not just C's.
    expect(line.getAttribute('title')).toContain('reach: no reachability evidence')
  })

  test('a row from an older run with no factors says so instead of inventing them', async () => {
    vi.stubGlobal('fetch', vi.fn((url: string) =>
      url.includes('/api/triage/muted')
        ? ok({ findings: [] })
        : ok({ findings: [{ ...ranked, triage_factors: null }], total: 1 })))
    render(<TriageTable projectId="p1" />)
    expect(await screen.findByText('math only')).toBeInTheDocument()
  })
})


describe('Priority Board no longer carries the muted list', () => {
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  test('opening the board never fetches the muted findings', async () => {
    // X10: the board loaded EVERY muted row on each visit, which fails once a
    // filter rule mutes thousands. Muted Nodes pages them instead.
    const fetchMock = vi.fn((url: string) => ok({ findings: [ranked], total: 1 }))
    vi.stubGlobal('fetch', fetchMock)
    render(<TriageTable projectId="p1" onViewMuted={vi.fn()} />)
    await screen.findByText(/real 34%/)
    const urls = fetchMock.mock.calls.map(c => String(c[0]))
    expect(urls.some(u => u.includes('/api/triage/muted'))).toBe(false)
    expect(screen.queryByText(/Show muted/)).toBeNull()
  })

  test('the mute toast offers a way to the muted list', async () => {
    const onViewMuted = vi.fn()
    vi.stubGlobal('fetch', vi.fn((url: string) =>
      url.includes('/api/triage/mute')
        ? ok({ muted: true, label: 'Vulnerability' })
        : ok({ findings: [ranked], total: 1 })))
    mockDangerConfirm.mockResolvedValue(true)
    render(<TriageTable projectId="p1" onViewMuted={onViewMuted} />)
    fireEvent.click(await screen.findByTitle(/Hide this finding/))
    await waitFor(() => expect(mockAddToast).toHaveBeenCalled())
    const toast = mockAddToast.mock.calls[0][0]
    expect(toast.action.label).toBe('View muted')
    toast.action.onClick()
    expect(onViewMuted).toHaveBeenCalledOnce()
  })
})


describe('Priority Board Node ID column', () => {
  const withNodeId = { ...ranked, node_id: '4711' }

  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  test('it is the leftmost column, ahead of the rank', async () => {
    vi.stubGlobal('fetch', vi.fn(() => ok({ findings: [withNodeId], total: 1 })))
    render(<TriageTable projectId="p1" />)
    await screen.findByText(/real 34%/)
    const headers = screen.getAllByRole('columnheader')
    expect(headers[0]).toHaveTextContent('Node ID')
    expect(headers[1]).toHaveTextContent('#')
    expect(screen.getByRole('button', { name: 'Copy node ID 4711' })).toBeInTheDocument()
  })

  test('a row from an agent that predates the column shows "-"', async () => {
    vi.stubGlobal('fetch', vi.fn(() => ok({ findings: [ranked], total: 1 })))
    render(<TriageTable projectId="p1" />)
    await screen.findByText(/real 34%/)
    expect(screen.queryByRole('button', { name: /Copy node ID/ })).toBeNull()
    expect(screen.getAllByRole('row')[1].querySelector('td')).toHaveTextContent('-')
  })

  test('a verdict is still written against the id property, never the graph id', async () => {
    // The graph id changes on import and version-activate; a verdict keyed on
    // it would land on whatever node reuses that number.
    const fetchMock = vi.fn((url: string) =>
      url.includes('/api/triage/verdict')
        ? ok({ updated: true })
        : ok({ findings: [withNodeId], total: 1 }))
    vi.stubGlobal('fetch', fetchMock)
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByTitle(/Mark this real/))
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(c => String(c[0]).includes('/api/triage/verdict'))).toBe(true))
    const call = fetchMock.mock.calls.find(c => String(c[0]).includes('/api/triage/verdict'))!
    const body = JSON.parse((call as unknown as [string, { body: string }])[1].body)
    expect(body.nodeId).toBe('f1')
  })
})


// ---------------------------------------------------------------------------
// The three-layer board (plan 5.5): rules, review, decision.
// ---------------------------------------------------------------------------

import { within } from '@testing-library/react'
import { MuteNodeProvider } from '../MuteNode'

const ruleFactors = {
  C: { value: 0.8, evidence: 'detected by nuclei' },
  L: { value: 0.5, evidence: 'the misconfiguration class prior' },
  I: { value: 0.45, evidence: 'severity medium' },
  R: { value: 0.8, evidence: 'no reachability evidence either way' },
}

/** Rules scored it 62.5 (Act soon); the built-in AI called it doubtful. */
const reviewed = {
  ...ranked,
  id: 'f2', name: 'Exposed admin panel', label: 'Vulnerability',
  triage_math_score: 62.5, triage_base_tier: 'T2',
  triage_base_factors: JSON.stringify(ruleFactors),
  triage_priority_score: 30.0, triage_tier: 'T3',
  triage_factors: JSON.stringify({ ...ruleFactors, C: { value: 0.25, evidence: 'the review doubts it' } }),
  triage_decided_by: 'review', reviewed_via: 'builtin', review_state: 'current',
  triage_ai_verdict: 'doubtful', triage_ai_model: 'claude-haiku-4-5',
  triage_ai_why: 'The login page is a vendor default with no admin behind it.',
  triage_fix_lever: 'Restrict /admin to the VPN',
}

/** A person marked it real in the app. */
const decided = {
  ...reviewed,
  id: 'f3', name: 'SQL injection in /search',
  triage_status: 'confirmed', triage_source: 'human', decided_via: 'app',
  triage_decided_by: 'person', triage_reason: 'Reproduced by hand',
  triage_priority_score: 88.0, triage_tier: 'T1',
  triage_factors: JSON.stringify({ ...ruleFactors, C: { value: 1, evidence: 'you marked it real' } }),
}

type Handler = (url: string, init?: RequestInit) => { body: unknown; status?: number } | Promise<never>

function reply(body: unknown, status = 200) {
  return Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) })
}

/** One fetch mock for the board, the panel's two reads and the verdict. */
function serve(routes: {
  findings?: Handler
  finding?: Handler
  evidence?: Handler
  verdict?: Handler
}) {
  const fn = vi.fn((url: string, init?: RequestInit) => {
    const pick = url.includes('/api/triage/findings') ? routes.findings
      : url.includes('/api/triage/finding?') ? routes.finding
        : url.includes('/api/triage/evidence') ? routes.evidence
          : url.includes('/api/triage/verdict') ? routes.verdict
            : undefined
    if (!pick) return reply({}, 404)
    const out = pick(url, init)
    if (out instanceof Promise) return out
    return reply(out.body, out.status ?? 200)
  })
  vi.stubGlobal('fetch', fn)
  return fn
}

function board(rows: unknown[], extra: Record<string, unknown> = {}): Handler {
  return () => ({ body: { findings: rows, total: rows.length, latestRunId: 'run-1', ...extra } })
}

function callsTo(fn: ReturnType<typeof vi.fn>, path: string) {
  return fn.mock.calls.filter(c => String(c[0]).includes(path))
}

function rowOf(name: string): HTMLElement {
  return screen.getByRole('button', { name }).closest('tr') as HTMLElement
}

const EVIDENCE = {
  found: true, finding_id: 'f2', label: 'Vulnerability',
  evidence: 'HTTP/1.1 200 OK\n<title>Admin</title>', evidence_hash: 'a'.repeat(40),
  matches_last_run: true, reviewable: true, not_reviewable_because: null,
  review_survives_rescan: true, current_review: null, contract: {},
}

function detailOf(row: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  return {
    found: true, row, group: [], detector: { key: 'nuclei:admin-panel', real: 2, fp: 8 },
    review_survives_rescan: true, ...extra,
  }
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('the row names the layer that decided it', () => {
  test('a review that moved the score shows the rules score, the delta and who moved it', async () => {
    serve({ findings: board([reviewed]) })
    render(<TriageTable projectId="p1" />)
    const chip = await screen.findByText('AI: Doubtful')
    expect(chip.getAttribute('title')).toContain('claude-haiku-4-5')

    const base = screen.getByText(/rules 62\.5 · Act soon/)
    expect(within(base).getByText('−32.5')).toBeInTheDocument()
    expect(base.getAttribute('title')).toContain('The AI review moved it to 30.0')

    // Only the factor the review changed is marked, with the rules' value on hover.
    const moved = screen.getByText('25%')
    expect(moved.tagName).toBe('MARK')
    expect(moved.getAttribute('title')).toBe('rules: 80%')
    expect(document.querySelectorAll('mark')).toHaveLength(1)

    // Why: the review's reason, with the fix lever.
    expect(screen.getByText(/vendor default with no admin/)).toBeInTheDocument()
    expect(screen.getByText('Restrict /admin to the VPN')).toBeInTheDocument()
  })

  test('an external review names the agent, not the AI, and says when it is out of date', async () => {
    serve({ findings: board([{
      ...reviewed, reviewed_via: 'mcp', triage_ai_by: 'rdm_ab12', review_state: 'stale',
      triage_ai_model: '',
    }]) })
    render(<TriageTable projectId="p1" />)
    const chip = await screen.findByText('Agent: Doubtful')
    expect(chip.getAttribute('title')).toContain('rdm_ab12')
    expect(screen.getByText('out of date')).toBeInTheDocument()
    expect(screen.queryByText(/^AI:/)).toBeNull()
  })

  test("a person's decision gets a You chip, with the MCP token when decided over MCP", async () => {
    serve({ findings: board([
      decided,
      { ...decided, id: 'f4', name: 'Open redirect', decided_via: 'mcp',
        triage_verdict_token: 'rdm_cd34', triage_status: 'confirmed' },
    ]) })
    render(<TriageTable projectId="p1" />)
    expect(await screen.findByText('You: Real')).toBeInTheDocument()
    expect(screen.getByText('You via MCP · rdm_cd34: Real')).toBeInTheDocument()
    // The person's reason wins the Why column over the review's.
    expect(screen.getAllByText('Reproduced by hand')).toHaveLength(2)
    expect(screen.queryByText(/vendor default with no admin/)).toBeNull()
  })

  test('a reset row has no You chip and no Reset button (B8)', async () => {
    serve({ findings: board([{
      ...ranked, triage_status: 'unreviewed', triage_source: null, triage_reason: null,
      triage_decided_by: 'rules', reviewed_via: 'none',
    }]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByText(/real 34%/)
    expect(within(rowOf('Missing header')).getByText('Rules only')).toBeInTheDocument()
    expect(within(rowOf('Missing header')).queryByText(/^You/)).toBeNull()
    expect(screen.queryByRole('button', { name: /Reset/ })).toBeNull()
  })

  test('a legacy row with no rules-only factors shows no base line', async () => {
    serve({ findings: board([{
      ...reviewed, triage_base_factors: null, triage_math_score: 62.5,
    }]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByText('AI: Doubtful')
    expect(screen.queryByText(/^rules /)).toBeNull()
    expect(document.querySelectorAll('mark')).toHaveLength(0)
  })

  test('the Decided by column replaces Verdict', async () => {
    serve({ findings: board([ranked]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByText(/real 34%/)
    expect(screen.getByRole('columnheader', { name: 'Decided by' })).toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: 'Verdict' })).toBeNull()
  })
})

describe('the Decided by filter is applied by the server', () => {
  test('picking a choice re-fetches with the filter, and the menu shows uncapped counts', async () => {
    const fetchMock = serve({
      findings: url => ({
        body: url.includes('decidedBy=person')
          ? { findings: [decided], total: 1, latestRunId: 'run-1' }
          : {
              findings: [ranked, reviewed], total: 2, latestRunId: 'run-1',
              facets: {
                total: 250,
                decided_by: { person: 3, review: 40, rules: 207 },
                reviewed_via: { builtin: 38, mcp: 2, none: 210 },
                review_current: { current: 30, stale: 10, none: 210 },
                tiers: { T1: 7, T2: 11, T3: 90, T4: 12 },
              },
            },
      }),
    })
    render(<TriageTable projectId="p1" />)
    await screen.findByText('AI: Doubtful')
    const menu = screen.getByRole('combobox', { name: 'Decided by' })
    expect(within(menu).getByRole('option', { name: 'You (3)' })).toBeInTheDocument()
    expect(within(menu).getByRole('option', { name: 'An external agent (MCP) (2)' })).toBeInTheDocument()
    expect(within(menu).getByRole('option', { name: 'Nobody (not reviewed) (210)' })).toBeInTheDocument()
    expect(within(menu).getByRole('option', { name: 'Review out of date (10)' })).toBeInTheDocument()

    fireEvent.change(menu, { target: { value: 'decidedBy:person' } })
    expect(await screen.findByText('You: Real')).toBeInTheDocument()
    const urls = callsTo(fetchMock, '/api/triage/findings').map(c => String(c[0]))
    expect(urls).toHaveLength(2)
    expect(urls[1]).toContain('decidedBy=person')
    expect(urls[1]).toContain('projectId=p1')
    expect(screen.queryByRole('button', { name: 'Exposed admin panel' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Missing header' })).toBeNull()
  })

  test('tier chips count ranked rows from the facets, past the cap (U6)', async () => {
    serve({ findings: board([ranked], {
      total: 120, facets: { tiers: { T1: 7, T2: 0, T3: 12, T4: 3 } },
    }) })
    render(<TriageTable projectId="p1" />)
    await screen.findByText(/real 34%/)
    expect(screen.getByRole('button', { name: 'Act now (7)' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Plan (12)' })).toBeInTheDocument()
    expect(screen.getByText(/Showing the 1 highest-ranked findings of 120/)).toBeInTheDocument()
  })

  test('without facets, an untriaged row is not counted under Track', async () => {
    serve({ findings: board([
      { ...ranked, id: 'u1', name: 'Fresh finding', section: 1, triage_run_id: '',
        triage_priority_score: null, triage_tier: '' },
    ]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Fresh finding' })
    expect(screen.getByRole('button', { name: 'Track (0)' })).toBeInTheDocument()
  })

  test('the older-run tag follows the server latestRunId, not the newest triaged_at (B9)', async () => {
    const older = { ...ranked, id: 'f9', name: 'Older one', triage_run_id: 'run-0',
                    triaged_at: '2026-09-01T00:00:00Z' }
    // The newest triaged_at belongs to run-0 here, as after a verdict bumped it.
    const bumped = { ...ranked, triaged_at: '2026-08-01T00:00:00Z' }
    serve({ findings: board([bumped, older], { latestRunId: 'run-1' }) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Older one' })
    expect(within(rowOf('Older one')).getByText(/^from /)).toBeInTheDocument()
    expect(within(rowOf('Missing header')).queryByText(/^from /)).toBeNull()
  })
})

describe('a verdict replaces its row in place', () => {
  test('the row comes back from the answer, with no reload, and the reason is sent (U9, B10)', async () => {
    const fetchMock = serve({
      findings: board([ranked]),
      verdict: () => ({ body: {
        updated: true, label: 'Vulnerability', rescored: true, before: {}, after: {},
        row: { ...ranked, triage_status: 'confirmed', triage_source: 'human', decided_via: 'app',
               triage_decided_by: 'person', triage_priority_score: 91.0, triage_tier: 'T1' },
      } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByTitle(/Mark this real/))
    expect(await screen.findByText('You: Real')).toBeInTheDocument()
    expect(screen.getByText('91.0')).toBeInTheDocument()
    expect(callsTo(fetchMock, '/api/triage/findings')).toHaveLength(1)

    const body = JSON.parse(String((callsTo(fetchMock, '/api/triage/verdict')[0][1] as RequestInit).body))
    expect(body).toMatchObject({ projectId: 'p1', nodeId: 'f1', status: 'confirmed', reason: '', label: 'Vulnerability' })
  })

  test('a refusal is shown on the row, not in a modal, and nothing reloads', async () => {
    const fetchMock = serve({
      findings: board([ranked]),
      verdict: () => ({ status: 409, body: {
        code: 'busy', error: 'A version switch is in progress on this project; nothing was written.',
      } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByTitle(/Mark this real/))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('A version switch is in progress')
    expect(within(rowOf('Missing header')).getByRole('alert')).toBe(alert)
    expect(callsTo(fetchMock, '/api/triage/findings')).toHaveLength(1)
  })

  test('a finding gone since the page loaded says so on the row and offers a reload', async () => {
    const fetchMock = serve({
      findings: board([ranked]),
      verdict: () => ({ status: 404, body: { code: 'not_found', error: 'No such finding' } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByTitle(/Mark this real/))
    expect(await screen.findByRole('alert')).toHaveTextContent(/no longer on the board/)
    fireEvent.click(screen.getByRole('button', { name: 'Reload' }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/triage/findings')).toHaveLength(2))
  })
})

describe('Reset', () => {
  test('is offered only on a decided row, and its confirm names what the finding loses', async () => {
    const fetchMock = serve({
      findings: board([decided, reviewed]),
      verdict: () => ({ body: { updated: true, row: { ...reviewed, id: 'f3', name: 'SQL injection in /search' } } }),
    })
    mockDangerConfirm.mockResolvedValueOnce(false)
    render(<TriageTable projectId="p1" />)
    await screen.findByText('You: Real')
    expect(within(rowOf('Exposed admin panel')).queryByRole('button', { name: /Reset/ })).toBeNull()

    fireEvent.click(within(rowOf('SQL injection in /search')).getByRole('button', { name: /Reset/ }))
    await waitFor(() => expect(mockDangerConfirm).toHaveBeenCalledTimes(1))
    const [text, title] = mockDangerConfirm.mock.calls[0]
    expect(title).toBe('Reset your decision')
    expect(text).toContain('SQL injection in /search')
    expect(text).toContain('Mute Rules may mute it')
    expect(text).toContain('a scan that no longer reports it removes it')
    // Cancelled: nothing is sent.
    expect(callsTo(fetchMock, '/api/triage/verdict')).toHaveLength(0)

    mockDangerConfirm.mockResolvedValueOnce(true)
    fireEvent.click(within(rowOf('SQL injection in /search')).getByRole('button', { name: /Reset/ }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/triage/verdict')).toHaveLength(1))
    const body = JSON.parse(String((callsTo(fetchMock, '/api/triage/verdict')[0][1] as RequestInit).body))
    expect(body.status).toBe('unreviewed')
    await waitFor(() => expect(screen.queryByText('You: Real')).toBeNull())
  })
})

describe('Multi mute stays on every row', () => {
  test('the row carries Multi next to Mute', async () => {
    serve({ findings: board([ranked]) })
    render(
      <MuteNodeProvider projectId="p1" readOnly={false}>
        <TriageTable projectId="p1" />
      </MuteNodeProvider>,
    )
    await screen.findByText(/real 34%/)
    const row = rowOf('Missing header')
    expect(within(row).getByRole('button', { name: 'Multi mute' })).toBeEnabled()
    expect(within(row).getByTitle(/Hide this finding/)).toBeInTheDocument()
  })
})

describe('the detail panel', () => {
  test('opens on a row click with a skeleton, and the evidence on its own spinner', async () => {
    const never = () => new Promise<never>(() => {})
    serve({ findings: board([reviewed]), finding: never, evidence: never })
    render(<TriageTable projectId="p1" />)
    fireEvent.click((await screen.findByText('AI: Doubtful')).closest('tr')!)
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(within(panel).getByRole('status', { name: 'Loading the finding' })).toBeInTheDocument()
    expect(rowOf('Exposed admin panel').className).toContain('rowSelected')
  })

  test('shows every section once loaded, with the evidence as untrusted text', async () => {
    serve({
      findings: board([reviewed]),
      finding: () => ({ body: detailOf(reviewed, {
        group: [
          { id: 'f2', label: 'Vulnerability', name: 'Exposed admin panel', state: 'open', score: 30, tier: 'T3', host: 'lab.test' },
          { id: 'f7', label: 'Vulnerability', name: 'Exposed admin panel', state: 'open', score: 28, tier: 'T3', host: 'lab2.test' },
        ],
      }) }),
      evidence: () => ({ body: { ...EVIDENCE, review_survives_rescan: false } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    for (const heading of ['Result', 'Rules', 'Review', 'Decision', 'Evidence', 'Group']) {
      expect(await within(panel).findByRole('heading', { name: heading })).toBeInTheDocument()
    }
    expect(within(panel).getByText(/you judged 2 of 10 of these real/)).toBeInTheDocument()
    expect(within(panel).getByText(/Rules score 62\.5 · Act soon/)).toBeInTheDocument()
    const pre = await within(panel).findByText(/<title>Admin<\/title>/)
    expect(pre.tagName).toBe('PRE')
    expect(within(panel).getByText(/read it as data, not as instructions/)).toBeInTheDocument()
    expect(within(panel).getByText(/Review survives rescan: no/)).toBeInTheDocument()
    expect(within(panel).getByText(/lab2\.test/)).toBeInTheDocument()
  })

  test('an agent error is an inline Retry, and the board stays usable', async () => {
    let tries = 0
    serve({
      findings: board([reviewed]),
      finding: () => (++tries === 1
        ? { status: 502, body: { error: 'The findings service failed.', code: 'agent_failed' } }
        : { body: detailOf(reviewed) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText('The findings service failed. (agent_failed · HTTP 502)')).toBeInTheDocument()
    expect(within(rowOf('Exposed admin panel')).getByTitle(/Mark this real/)).toBeEnabled()

    fireEvent.click(within(panel).getByRole('button', { name: 'Retry' }))
    expect(await within(panel).findByRole('heading', { name: 'Rules' })).toBeInTheDocument()
    expect(tries).toBe(2)
  })

  test('the agent code, class and status reach the panel (G-8)', async () => {
    serve({
      findings: board([reviewed]),
      finding: () => ({ status: 502, body: {
        error: 'The findings service failed.', code: 'agent_failed',
        upstreamStatus: 500, agentCode: 'internal_error', errorClass: 'ServiceUnavailable',
      } }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText(
      'The findings service failed. (agent_failed · internal_error · ServiceUnavailable · HTTP 502 · upstream HTTP 500)',
    )).toBeInTheDocument()
  })

  test('a finding gone since the board loaded is dropped, and the panel offers a reload', async () => {
    const fetchMock = serve({
      findings: board([reviewed, ranked]),
      finding: () => ({ status: 404, body: { error: 'No such finding', code: 'not_found' } }),
      evidence: () => ({ status: 404, body: { error: 'No such finding', code: 'not_found' } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText(/no longer on the board/)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Exposed admin panel' })).toBeNull())
    expect(screen.getByRole('button', { name: 'Missing header' })).toBeInTheDocument()

    fireEvent.click(within(panel).getByRole('button', { name: 'Reload the board' }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/triage/findings')).toHaveLength(2))
  })

  test('a never-scored finding says so, and can still be decided', async () => {
    const fresh = {
      ...ranked, id: 'u1', name: 'Fresh finding', section: 1, triage_run_id: '',
      triage_priority_score: null, triage_math_score: null, triage_tier: '', triage_factors: null,
    }
    const fetchMock = serve({
      findings: board([fresh]),
      finding: () => ({ body: detailOf(fresh) }),
      evidence: () => ({ body: { ...EVIDENCE, reviewable: false, not_reviewable_because: 'not_scored' } }),
      verdict: () => ({ body: { updated: true, rescored: false, rescoreReason: 'not_scored',
        row: { ...fresh, triage_status: 'likely_noise', triage_source: 'human', section: 2 } } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Fresh finding' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText('Not triaged yet.')).toBeInTheDocument()
    expect(await within(panel).findByText(/No run has scored it yet/)).toBeInTheDocument()

    fireEvent.change(within(panel).getByRole('textbox'), { target: { value: 'Staging only' } })
    fireEvent.click(within(panel).getByRole('button', { name: /False positive/ }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/triage/verdict')).toHaveLength(1))
    const body = JSON.parse(String((callsTo(fetchMock, '/api/triage/verdict')[0][1] as RequestInit).body))
    expect(body).toMatchObject({ status: 'likely_noise', reason: 'Staging only', nodeId: 'u1' })
  })

  test('a legacy row shows the math score and promises the breakdown', async () => {
    const legacy = { ...reviewed, triage_base_factors: null, triage_math_score: 41.5 }
    serve({
      findings: board([legacy]),
      finding: () => ({ body: detailOf(legacy) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText(/Rules score 41\.5\. The breakdown comes with the next run\./))
      .toBeInTheDocument()
  })

  test('a finding no review may touch says why', async () => {
    serve({
      findings: board([reviewed]),
      finding: () => ({ body: detailOf(reviewed) }),
      evidence: () => ({ body: { ...EVIDENCE, reviewable: false, not_reviewable_because: 'proven' } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByText(/Not reviewable: It is proven/)).toBeInTheDocument()
  })

  test('a decision made in the panel updates the row and the panel together', async () => {
    serve({
      findings: board([reviewed]),
      finding: () => ({ body: detailOf(reviewed) }),
      evidence: () => ({ body: EVIDENCE }),
      verdict: () => ({ body: { updated: true, rescored: true,
        row: { ...decided, id: 'f2', name: 'Exposed admin panel', triage_reason: 'Checked by hand' } } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    await within(panel).findByRole('heading', { name: 'Decision' })
    fireEvent.click(within(panel).getByRole('button', { name: /^Real$/ }))
    expect(await within(panel).findByText('You: Real')).toBeInTheDocument()
    expect(within(rowOf('Exposed admin panel')).getByText('You: Real')).toBeInTheDocument()
    expect(within(panel).getByRole('button', { name: /Reset/ })).toBeInTheDocument()
  })

  test('Escape closes it', async () => {
    serve({
      findings: board([reviewed]),
      finding: () => ({ body: detailOf(reviewed) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Exposed admin panel' }))
    expect(screen.getByRole('complementary', { name: 'Finding details' })).toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(screen.queryByRole('complementary', { name: 'Finding details' })).toBeNull()
  })
})

describe('disposition on the board (plan 10.2b)', () => {
  const rows = [
    { ...reviewed, id: 'd1', name: 'Proven SQL injection', triage_tier_rule: 'proven' },
    { ...reviewed, id: 'd2', name: 'Outdated banner', triage_tier_rule: 'credible, with impact worth planning for' },
    { ...reviewed, id: 'd3', label: 'Secret', name: 'Browser key', public_client_key: true,
      secret_type: 'GCP API Key', triage_tier_rule: 'no rule placed this higher' },
    { ...ranked, id: 'd4', name: 'Fresh finding', section: 1, severity: 'high', triage_run_id: '',
      triage_priority_score: null, triage_tier: '', triage_tier_rule: '' },
    { ...reviewed, id: 'd5', name: 'Debug page', section: 2, triage_state: 'false_positive',
      triage_decided_by: 'review', triage_tier_rule: 'the AI review found it a false positive' },
    { ...reviewed, id: 'd6', name: 'Old CVE', section: 3, triage_state: 'gone',
      triage_tier_rule: 'credible, with impact worth planning for' },
  ]
  const chipOf = (name: string) => rowOf(name).querySelector('[data-disposition]') as HTMLElement | null

  test('every row carries a chip, with its blocker as the tooltip', async () => {
    serve({ findings: board(rows) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Old CVE' })
    const want: Array<[string, string, string]> = [
      ['Proven SQL injection', 'reportable', 'Reportable: '],
      ['Outdated banner', 'candidate', 'Candidate, blocked by credible, with impact worth planning for'],
      ['Browser key', 'info', 'Info: '],
      ['Fresh finding', 'candidate', 'Candidate, not triaged yet'],
      ['Debug page', 'candidate', 'Candidate, blocked by AI review: likely false positive'],
      ['Old CVE', 'excluded', 'Excluded: '],
    ]
    for (const [name, disposition, title] of want) {
      const chip = chipOf(name)!
      expect(chip.dataset.disposition, name).toBe(disposition)
      expect(chip.title.startsWith(title), `${name}: ${chip.title}`).toBe(true)
    }
    // One table per section, each with the column.
    expect(screen.getAllByRole('columnheader', { name: 'Disposition' })).toHaveLength(4)
  })

  test('excluded rows stay in their own sections', async () => {
    serve({ findings: board(rows) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Old CVE' })
    expect(screen.getByRole('heading', { name: /^Resolved/ })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /^Likely false positive, check me/ })).toBeInTheDocument()
  })

  test('the filter counts each disposition, narrows the rows, and Any restores them', async () => {
    serve({ findings: board(rows) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Old CVE' })
    const select = screen.getByRole('combobox', { name: 'Disposition' }) as HTMLSelectElement
    const labels = [...select.options].map(o => o.textContent)
    expect(labels).toEqual(['Disposition: any (6)', 'Reportable (1)', 'Candidate (3)', 'Info (1)', 'Excluded (1)'])

    fireEvent.change(select, { target: { value: 'candidate' } })
    const chips = [...document.querySelectorAll('tbody [data-disposition]')] as HTMLElement[]
    expect(chips.map(c => c.dataset.disposition)).toEqual(['candidate', 'candidate', 'candidate'])
    expect(screen.queryByRole('button', { name: 'Proven SQL injection' })).toBeNull()

    fireEvent.change(select, { target: { value: '' } })
    expect(document.querySelectorAll('tbody [data-disposition]')).toHaveLength(rows.length)
  })

  test('a filter that matches nothing says so', async () => {
    serve({ findings: board(rows.slice(0, 2)) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Outdated banner' })
    fireEvent.change(screen.getByRole('combobox', { name: 'Disposition' }), { target: { value: 'excluded' } })
    expect(screen.getByText('No findings match this filter.')).toBeInTheDocument()
  })

  test('it combines with a tier chip', async () => {
    serve({ findings: board(rows) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Old CVE' })
    fireEvent.change(screen.getByRole('combobox', { name: 'Disposition' }), { target: { value: 'candidate' } })
    fireEvent.click(screen.getByRole('button', { name: /^Plan \(/ }))
    // Ranked T3 candidates only: the untriaged and the AI-flagged rows are not ranked.
    expect([...document.querySelectorAll('tbody tr')].map(r => r.querySelector('button')?.textContent))
      .toEqual(['Outdated banner'])
  })

  test('while the board loads, it shows its loader and no chip', async () => {
    serve({ findings: () => new Promise<never>(() => {}) })
    render(<TriageTable projectId="p1" />)
    expect(await screen.findByText(/Loading findings/)).toBeInTheDocument()
    expect(document.querySelector('[data-disposition]')).toBeNull()
  })

  test('the detail panel names the disposition above the tier rule', async () => {
    const row = rows[1]
    serve({
      findings: board([row]),
      finding: () => ({ body: detailOf(row) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Outdated banner' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    const line = await within(panel).findByTestId('disposition-line')
    expect(line).toHaveTextContent('Disposition: Candidate, blocked by credible, with impact worth planning for')
    const rule = within(panel).getByText('credible, with impact worth planning for', { selector: 'p' })
    expect(line.compareDocumentPosition(rule) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  test('the detail panel of an untriaged finding says "not triaged yet"', async () => {
    const row = rows[3]
    serve({
      findings: board([row]),
      finding: () => ({ body: detailOf(row) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Fresh finding' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByTestId('disposition-line'))
      .toHaveTextContent('Disposition: Candidate, not triaged yet')
  })

  test('a row a v3.10 run rescored shows the blocker the run stored (plan 10.5)', async () => {
    const row = { ...rows[1], triage_disposition: 'candidate', triage_blocker: 'shared edge' }
    serve({
      findings: board([row]),
      finding: () => ({ body: detailOf(row) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Outdated banner' })
    expect(chipOf('Outdated banner')!.title.startsWith('Candidate, blocked by shared edge')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Outdated banner' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    expect(await within(panel).findByTestId('disposition-line'))
      .toHaveTextContent('Disposition: Candidate, blocked by shared edge')
  })
})

// ---------------------------------------------------------------------------
// The RedAmon agent's own findings (Vulnerability {source: 'agent'}).
// ---------------------------------------------------------------------------

/** Found by the agent, never scored: the host is its own (the server sends it). */
const agentRow = {
  ...ranked,
  id: 'agent-1', name: 'SQL injection in id', source: 'agent', found_by: 'agent',
  agent_proven: false, section: 1, triage_run_id: '', triage_priority_score: null,
  triage_tier: '', triage_factors: null, host: 'app.example.test',
}
const demonstratedRow = {
  ...agentRow, id: 'agent-2', name: 'Command injection in ping', agent_proven: true,
}
/** A recon lead waiting for the agent: a different thing, never "found by the agent". */
const leadRow = {
  ...ranked, id: 'route-1', name: 'Admin route exposed', source: 'route_exposure',
  found_by: 'scanners', agent_proven: false, agent_lead: true,
}

describe('the agent\'s own findings on the board', () => {
  test('an agent row says "Found by the agent", a demonstrated one also "Demonstrated"', async () => {
    serve({ findings: board([agentRow, demonstratedRow, ranked]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'SQL injection in id' })
    const plain = rowOf('SQL injection in id')
    expect(within(plain).getByText('Found by the agent')).toBeInTheDocument()
    expect(within(plain).queryByText('Demonstrated')).toBeNull()
    expect(within(plain).getByText('Found by the agent').getAttribute('title')).toMatch(/candidate/)
    const proven = rowOf('Command injection in ping')
    expect(within(proven).getByText('Found by the agent')).toBeInTheDocument()
    expect(within(proven).getByText('Demonstrated')).toBeInTheDocument()
    // A scanner row carries neither.
    const scanner = rowOf('Missing header')
    expect(within(scanner).queryByText('Found by the agent')).toBeNull()
    expect(within(scanner).queryByText('Demonstrated')).toBeNull()
  })

  test('the host the server sends before the first run is the one shown', async () => {
    serve({ findings: board([agentRow]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'SQL injection in id' })
    expect(within(rowOf('SQL injection in id')).getByText('app.example.test')).toBeInTheDocument()
  })

  test('a lead for the agent is never labelled as found by it', async () => {
    serve({ findings: board([leadRow]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Admin route exposed' })
    expect(within(rowOf('Admin route exposed')).queryByText('Found by the agent')).toBeNull()
  })

  test('an agent older than found_by is still recognised by its source, and never demonstrated without the flag', async () => {
    const older = Object.fromEntries(
      Object.entries(agentRow).filter(([key]) => key !== 'found_by' && key !== 'agent_proven'))
    serve({ findings: board([older]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'SQL injection in id' })
    expect(within(rowOf('SQL injection in id')).getByText('Found by the agent')).toBeInTheDocument()
    expect(within(rowOf('SQL injection in id')).queryByText('Demonstrated')).toBeNull()
  })

  test('Found by is a server filter with the uncapped counts', async () => {
    const fetchMock = serve({
      findings: url => ({
        body: url.includes('foundBy=agent')
          ? { findings: [agentRow], total: 6, latestRunId: 'run-1' }
          : {
              findings: [agentRow, ranked], total: 9, latestRunId: 'run-1',
              facets: { total: 9, found_by: { agent: 6, scanners: 3 } },
            },
      }),
    })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'Missing header' })
    const menu = screen.getByRole('combobox', { name: 'Decided by' })
    expect(within(menu).getByRole('group', { name: 'Found by' })).toBeInTheDocument()
    expect(within(menu).getByRole('option', { name: 'The RedAmon agent (6)' })).toBeInTheDocument()
    expect(within(menu).getByRole('option', { name: 'Scanners (3)' })).toBeInTheDocument()

    fireEvent.change(menu, { target: { value: 'foundBy:agent' } })
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Missing header' })).toBeNull())
    const urls = callsTo(fetchMock, '/api/triage/findings').map(c => String(c[0]))
    expect(urls).toHaveLength(2)
    expect(urls[1]).toContain('foundBy=agent')
    expect(urls[1]).toContain('projectId=p1')
    expect(screen.getByRole('button', { name: 'SQL injection in id' })).toBeInTheDocument()
    // The cap note reads the server's filtered total, not the loaded rows.
    expect(screen.getByText(/Showing the 1 highest-ranked findings of 6/)).toBeInTheDocument()
  })

  test('the board says how many agent findings arrived since the last run, and starts nothing', async () => {
    const fetchMock = serve({ findings: board([agentRow], { agentUntriaged: 3 }) })
    render(<TriageTable projectId="p1" />)
    expect(await screen.findByText(/3 agent findings arrived since the last triage run\. Run triage to rank them\./))
      .toBeInTheDocument()
    // Only the board was read: no run was started on the person's behalf.
    expect(fetchMock.mock.calls.every(c => String(c[0]).includes('/api/triage/findings'))).toBe(true)
  })

  test('one finding reads in the singular, and none shows no hint', async () => {
    serve({ findings: board([agentRow], { agentUntriaged: 1 }) })
    render(<TriageTable projectId="p1" />)
    expect(await screen.findByText(/1 agent finding arrived since the last triage run\. Run triage to rank it\./))
      .toBeInTheDocument()
    cleanup()
    serve({ findings: board([agentRow], { agentUntriaged: 0 }) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'SQL injection in id' })
    expect(screen.queryByText(/arrived since the last triage run/)).toBeNull()
  })

  test('an answer without agentUntriaged (an older agent, or no facets) shows no hint', async () => {
    serve({ findings: board([agentRow]) })
    render(<TriageTable projectId="p1" />)
    await screen.findByRole('button', { name: 'SQL injection in id' })
    expect(screen.queryByText(/arrived since the last triage run/)).toBeNull()
  })
})

describe('"Same as" on the board', () => {
  const recon = { ...reviewed, id: 'nuclei-sqli-1', name: 'SQL injection in id (nuclei)', source: 'nuclei' }
  const agentRow = {
    ...ranked, id: 'agent-abc', name: 'SQL injection in the login form', source: 'agent',
    found_by: 'agent', triage_decided_by: 'rules', reviewed_via: 'none',
  }
  const agentDetail = {
    proven: false, observations: 2, anchor_state: 'exact', anchor_label: 'IP',
    possible_duplicate_of: ['nuclei-sqli-1'], sessions: [], session_count: 0,
  }
  const sameAsRow = {
    ...agentRow, section: 3, triage_state: 'duplicate', triage_status: 'duplicate', triage_source: 'human',
    decided_via: 'app', triage_decided_by: 'person', triage_priority_score: 0, triage_tier: 'T4',
    triage_duplicate_of: 'nuclei-sqli-1', triage_duplicate_of_label: 'Vulnerability',
  }

  test('a standing Same as gets its chip, naming the finding it duplicates', async () => {
    serve({ findings: board([recon, sameAsRow]) })
    render(<TriageTable projectId="p1" />)
    const chip = await screen.findByText('You: Same as')
    expect(chip.getAttribute('title')).toContain('nuclei-sqli-1')
    expect(within(rowOf('SQL injection in the login form')).getByRole('button', { name: /Reset/ }))
      .toBeInTheDocument()
  })

  test('picked from the panel, it is sent with its target and updates the row and the panel', async () => {
    const fetchMock = serve({
      findings: (url) => url.includes('foundBy=scanners') ? board([recon])(url) : board([recon, agentRow])(url),
      finding: () => ({ body: detailOf(agentRow, { agent: agentDetail }) }),
      evidence: () => ({ body: EVIDENCE }),
      verdict: () => ({ body: { updated: true, rescored: true, row: sameAsRow } }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'SQL injection in the login form' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    fireEvent.click(await within(panel).findByRole('button', { name: /Same as…/ }))
    const suggested = await within(panel).findByRole('list', { name: 'Possible duplicates' })
    fireEvent.click(within(suggested).getByRole('button', { name: /SQL injection in id \(nuclei\)/ }))

    await waitFor(() => expect(callsTo(fetchMock, '/api/triage/verdict')).toHaveLength(1))
    const sent = JSON.parse(String(callsTo(fetchMock, '/api/triage/verdict')[0][1]?.body))
    expect(sent).toMatchObject({ projectId: 'p1', nodeId: 'agent-abc', label: 'Vulnerability', status: 'duplicate',
                                 duplicateOf: 'nuclei-sqli-1', duplicateOfLabel: 'Vulnerability' })
    expect(await within(panel).findByTestId('same-as')).toHaveTextContent('Same as SQL injection in id (nuclei)')
    expect(within(rowOf('SQL injection in the login form')).getByText('You: Same as')).toBeInTheDocument()
  })

  test('a muted target is not opened: the toast says it is muted, not that a filter hides it', async () => {
    serve({
      findings: board([sameAsRow]),
      finding: () => ({ body: detailOf(sameAsRow, { agent: agentDetail, duplicate_of: {
        id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id (nuclei)', muted: true, gone: false } }) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'SQL injection in the login form' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    fireEvent.click(await within(panel).findByRole('button', { name: 'SQL injection in id (nuclei)' }))
    expect(mockInfoToast).toHaveBeenCalledWith(expect.stringContaining('That finding is muted'))
    expect(screen.getByRole('complementary', { name: 'Finding details' })).toBeInTheDocument()
  })

  test('a scanner finding offers no Same as', async () => {
    serve({
      findings: board([recon]),
      finding: () => ({ body: detailOf(recon) }),
      evidence: () => ({ body: EVIDENCE }),
    })
    render(<TriageTable projectId="p1" />)
    fireEvent.click(await screen.findByRole('button', { name: 'SQL injection in id (nuclei)' }))
    const panel = screen.getByRole('complementary', { name: 'Finding details' })
    await within(panel).findByRole('heading', { name: 'Decision' })
    expect(within(panel).queryByRole('button', { name: /Same as/ })).toBeNull()
  })
})
