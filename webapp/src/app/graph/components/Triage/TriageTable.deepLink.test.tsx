/**
 * The Priority Board applies a link's filters (Insights v2, plan §5.7): the
 * disposition, the tier and a search text narrow the loaded rows, the search
 * shows as a chip that removes it, and a linked finding opens its detail panel
 * once the rows that hold it have loaded.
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

vi.mock('@/components/ui', () => ({
  useAlertModal: () => ({ alertError: vi.fn(), dangerConfirm: vi.fn() }),
  useToast: () => ({ success: vi.fn(), error: vi.fn(), info: vi.fn(), addToast: vi.fn() }),
  WikiInfoButton: () => null,
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))
vi.mock('@/hooks/useCypherFixTriageWS', () => ({
  useCypherFixTriageWS: () => ({
    status: 'idle', currentPhase: null, progress: null, findings: [],
    error: null, thinking: '', startTriage: vi.fn(), stopTriage: vi.fn(), disconnect: vi.fn(),
  }),
}))
vi.mock('@/components/triage/TriageRunButton', () => ({ TriageRunButton: () => null, default: () => null }))
vi.mock('../CypherFixTab/TriageProgress/TriageProgress', () => ({ TriageProgress: () => null, PHASE_LABELS: {} }))
vi.mock('./TriageDetailPanel', () => ({
  TriageDetailPanel: ({ target }: { target: { id: string } }) => <div data-testid="detail">{target.id}</div>,
}))

import { TriageTable } from './TriageTable'

const row = (id: string, over: Record<string, unknown>) => ({
  id, label: 'Vulnerability', name: id, severity: 'high', source: 'nuclei', section: 0,
  triage_state: 'open', triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
  triage_signals: [], triage_source: null, triage_ai_verdict: null, triage_run_id: 'run-1', ...over,
})
const ROWS = [
  row('admin-panel', { triage_tier: 'T1', triage_priority_score: 80, triage_disposition: 'candidate', triage_blocker: 'reachable now unknown', location: 'https://admin.example.test/' }),
  row('old-banner', { triage_tier: 'T3', triage_priority_score: 30, triage_disposition: 'candidate', triage_blocker: 'credible', location: 'https://www.example.test/' }),
  row('proven-rce', { triage_tier: 'T1', triage_priority_score: 95, triage_tier_rule: 'proven', triage_disposition: 'reportable', location: 'https://api.example.test/' }),
]

describe('TriageTable deep link', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ ok: true, json: () => Promise.resolve({ findings: ROWS, total: 3 }) })))
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
  })

  test('disposition, tier and search narrow the rows, and the search chip removes itself', async () => {
    const applied = vi.fn()
    render(<TriageTable projectId="p1" deepLink={{ disposition: 'candidate', tier: 'T1', q: 'admin', finding: null, label: null }} onDeepLinkApplied={applied} />)
    await waitFor(() => expect(screen.getByText('admin-panel')).toBeInTheDocument())
    expect(screen.queryByText('old-banner')).toBeNull()
    expect(screen.queryByText('proven-rce')).toBeNull()
    expect(applied).toHaveBeenCalled()
    fireEvent.click(screen.getByText(/Search: admin/))
    await waitFor(() => expect(screen.queryByText(/Search: admin/)).toBeNull())
  })

  test('a linked finding opens its detail panel once the rows have loaded', async () => {
    render(<TriageTable projectId="p1" deepLink={{ disposition: null, tier: null, q: null, finding: 'proven-rce', label: 'Vulnerability' }} />)
    await waitFor(() => expect(screen.getByTestId('detail')).toHaveTextContent('proven-rce'))
  })

  test('without a link nothing is filtered or opened', async () => {
    render(<TriageTable projectId="p1" />)
    await waitFor(() => expect(screen.getByText('old-banner')).toBeInTheDocument())
    expect(screen.getByText('admin-panel')).toBeInTheDocument()
    expect(screen.queryByTestId('detail')).toBeNull()
  })
})
