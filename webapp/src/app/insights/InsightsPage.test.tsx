/**
 * /insights does not wait for its summary (INS-5): `/api/insights/summary` is the slowest read of
 * the slowest page, and it used to gate everything below the header, the tab bar included. The
 * tabs now draw at once; the CVE and Chains tabs, which need nothing from the summary, read and
 * show their data while it is still pending; the panels drawn from it hold their place.
 *
 * The real query hooks run, so "read" means a request the browser would send.
 *
 * Run: npx vitest run --no-file-parallelism src/app/insights/InsightsPage.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import type { ChainsAnswer, CvesAnswer } from '@/lib/insights/types'

const h = vi.hoisted(() => ({ search: '' }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/insights',
  useSearchParams: () => new URLSearchParams(h.search),
}))
vi.mock('next/link', () => ({ default: ({ href, children, ...p }: { href: string; children: ReactNode }) => <a href={href} {...p}>{children}</a> }))
vi.mock('@/components/ui', () => ({
  WikiInfoButton: () => null,
  Drawer: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({
    projectId: 'p1', userId: 'u1', isLoading: false,
    currentProject: { id: 'p1', name: 'Synthetic', targetDomain: 'example.com', ipMode: false, domainBatchMode: false },
  }),
}))
vi.mock('@/hooks/useProjects', () => ({ useProjects: () => ({ data: [], isLoading: false, isError: false }) }))

import { InsightsPage } from './InsightsPage'

const chains: ChainsAnswer = {
  raw: true,
  kpis: { chains: 1, active: 0, completed: 1, aborted: 0, steps: 1, ok: 1, failed: 0, findings: 0, confirms: 0, confirmsProof: 0, promoted: 0 },
  chains: [{ chainId: 'c1', title: 'A synthetic chain', status: 'completed', pathType: null, phases: [], steps: 1, ok: 1, findings: 0, failures: 0, boardFindings: 0, updatedAt: null }],
  findingTypes: [], failures: [], tools: [], activity: [],
}
const cves: CvesAnswer = {
  kpis: { total: 1, kev: 0, epss50: 0, poc: 0, noIntel: 1, corroborated: 0, proven: 0 }, evidence: [], next: null, truncated: false,
  rows: [{ id: 'CVE-2099-00001', cvss: 7.5, severity: 'high', kev: null, epss: null, has_poc: null, has_template: null, intelAt: null, cwe: null, cweName: null,
    techNodeId: '1', tech: 'Synthetic httpd', version: '1.0', hosts: ['app.example.com'], hostCount: 1, grade: 'association', citedBy: [] }],
  techs: [], ladder: [], cwes: [], scatter: [], severityGrade: [], hostsTop: [],
}

let fetchMock: ReturnType<typeof vi.fn>
const reads = (path: string) => fetchMock.mock.calls.filter(([u]) => new URL(String(u), 'http://redamon.test').pathname === path).length

function renderPage(search: string) {
  h.search = search
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}><InsightsPage /></QueryClientProvider>)
}

beforeEach(() => {
  fetchMock = vi.fn((input: string) => {
    const path = new URL(String(input), 'http://redamon.test').pathname
    // The summary never answers within the test: everything asserted happens while it is pending.
    if (path === '/api/insights/summary') return new Promise<Response>(() => {})
    if (path === '/api/insights/chains') return Promise.resolve(new Response(JSON.stringify(chains)))
    if (path === '/api/insights/cves') return Promise.resolve(new Response(JSON.stringify(cves)))
    if (path === '/api/triage/findings') return Promise.resolve(new Response(JSON.stringify({ findings: [], total: 0, latestRunId: null })))
    return Promise.resolve(new Response(JSON.stringify({})))
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('Insights while the summary is pending', () => {
  test('the tab bar draws at once', () => {
    renderPage('project=p1')
    expect(screen.getAllByRole('tab').map(t => t.textContent)).toEqual(['Overview', 'Findings', 'CVEs & exploits', 'Attack surface', 'Agent chains'])
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByRole('tabpanel')).toBeInTheDocument()
  })

  test('the Agent chains tab reads and shows its chains', async () => {
    renderPage('project=p1&view=chains')
    expect(await screen.findByText('A synthetic chain')).toBeInTheDocument()
    expect(reads('/api/insights/chains')).toBe(1)
    expect(reads('/api/insights/summary')).toBe(1)
    expect(screen.getByText('Reading the project…')).toBeInTheDocument()
  })

  test('the CVE tab reads and shows its CVEs', async () => {
    renderPage('project=p1&view=cves')
    expect(await screen.findByText('CVE-2099-00001')).toBeInTheDocument()
    expect(screen.getByLabelText('Search CVEs')).toBeInTheDocument()
  })

  test('a panel drawn from the summary holds its place and draws nothing else', async () => {
    renderPage('project=p1&view=overview')
    const panel = screen.getByRole('tabpanel')
    expect(panel).toHaveTextContent('Loading this view…')
    await waitFor(() => expect(reads('/api/insights/summary')).toBe(1))
    expect(screen.queryByText(/ready for the report/)).toBeNull()
  })
})
