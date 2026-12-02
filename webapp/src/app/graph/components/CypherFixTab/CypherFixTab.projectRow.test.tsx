/**
 * The CypherFix tab reads the project row through useProjectRow's query (W2 review, finding 5): the
 * same key as every other reader and the same read, so a read that left before a save the cache
 * already holds never rolls the row back while the tab is mounted. Its own queryFn on that key ran
 * without the guard whenever the tab's observer started the read.
 *
 * The real query layer and hooks; fetch, the remediation list and the tab's panels are doubles.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/CypherFixTab/CypherFixTab.projectRow.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act, waitFor, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { projectKeys } from '@/lib/queryKeys'
import type { ProjectRow } from '@/hooks/useProjectRow'

const REMEDIATION = vi.hoisted(() => ({ id: 'r1', title: 'Fix the header' }))
vi.mock('@/hooks', () => ({
  useRemediations: () => ({
    remediations: [REMEDIATION], allRemediations: [REMEDIATION], isLoading: false, error: null, refetch: vi.fn(),
    refreshRemediation: vi.fn(), updateRemediationAsync: vi.fn(), deleteRemediationAsync: vi.fn(),
  }),
}))
vi.mock('@/components/ui', () => ({ useAlertModal: () => ({ alertError: vi.fn() }) }))
vi.mock('./EmptyState/EmptyState', () => ({ EmptyState: () => null }))
vi.mock('./TriageProgress/TriageProgress', () => ({ TriageProgress: () => null }))
vi.mock('@/components/triage/TriageRunBanner', () => ({ TriageRunBanner: () => null }))
vi.mock('./DiffViewer/DiffViewer', () => ({ DiffViewer: () => null }))
vi.mock('./RemediationDashboard/RemediationDashboard', () => ({
  RemediationDashboard: (p: { onSelectRemediation: (r: unknown) => void }) => (
    <button onClick={() => p.onSelectRemediation(REMEDIATION)}>open</button>
  ),
}))
// The detail is where the tab shows the CypherFix settings the project row lacks.
vi.mock('./RemediationDetail/RemediationDetail', () => ({
  RemediationDetail: ({ missingSettings }: { missingSettings: string[] }) => (
    <div data-testid="missing">{missingSettings.join(', ') || 'none'}</div>
  ),
}))

import { CypherFixTab } from './CypherFixTab'

const V1 = '2026-11-01T10:00:00.000Z'
const V2 = '2026-11-01T11:00:00.000Z'
const TRIAGE = { status: 'connected', currentPhase: null, progress: 0, findings: [], thinking: '',
  error: null, notice: null, startTriage: vi.fn(), stopTriage: vi.fn(), disconnect: vi.fn() }
const SETTINGS = { cypherfixGithubToken: 'set', cypherfixDefaultBranch: 'main', cypherfixBranchPrefix: 'fix/' }

let reads: number
let signals: unknown[]
let answer: () => Response | Promise<Response>
const rowAt = (version: string, extra: Record<string, unknown> = {}) =>
  new Response(JSON.stringify({ id: 'p1', name: 'Lab', targetDomain: 'example.com', ...SETTINGS, cypherfixDefaultRepo: null, updatedAt: version, ...extra }), { status: 200 })

beforeEach(() => {
  reads = 0
  signals = []
  answer = () => rowAt(V1)
  vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: RequestInit) => {
    expect(String(url)).toBe('/api/projects/p1')
    signals.push(init?.signal)
    reads += 1
    return answer()
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('the CypherFix tab on the shared project row', () => {
  test('a read that left before a save the cache holds keeps the saved row', async () => {
    const client = new QueryClient()
    render(
      <QueryClientProvider client={client}>
        <CypherFixTab projectId="p1" userId="u1" triage={TRIAGE as never} showTriageProgress={false}
          onStartTriage={vi.fn()} onCloseTriageProgress={vi.fn()} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByText('open'))
    await waitFor(() => expect(screen.getByTestId('missing')).toHaveTextContent('Default Repository'))
    expect(reads).toBe(1)

    let deliver!: () => void
    answer = () => new Promise<Response>((resolve) => { deliver = () => resolve(rowAt(V1)) })
    act(() => { void client.invalidateQueries({ queryKey: projectKeys.row('p1') }) })
    await waitFor(() => expect(reads).toBe(2))
    // The CypherFix settings saved meanwhile, answered with the row.
    act(() => {
      client.setQueryData<ProjectRow>(projectKeys.row('p1'), old => ({ ...old!, cypherfixDefaultRepo: 'acme/app', updatedAt: V2 as never }))
    })
    await waitFor(() => expect(screen.getByTestId('missing')).toHaveTextContent('none'))

    await act(async () => { deliver(); await new Promise(r => setTimeout(r, 0)) })
    // The slow read has answered: what the cache holds now is what that answer left.
    await waitFor(() => expect(client.getQueryState(projectKeys.row('p1'))?.fetchStatus).toBe('idle'))
    expect(client.getQueryData<ProjectRow>(projectKeys.row('p1'))).toMatchObject({ cypherfixDefaultRepo: 'acme/app', updatedAt: V2 })
    expect(screen.getByTestId('missing')).toHaveTextContent('none')
    // useProjectRow's read: each one carries the query's signal.
    expect(signals).toHaveLength(2)
    for (const signal of signals) expect(signal).toBeInstanceOf(AbortSignal)
  })
})
