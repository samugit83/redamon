/**
 * The CVE search box (INS-4): each search re-reads every CVE of the project on the server, so a
 * burst of typing sends one read, after the pause, with the whole term. The real query hook runs
 * here, so the count is the requests the browser would send.
 *
 * Run: npx vitest run --no-file-parallelism src/app/insights/components/cves/CvesTab.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { CvesAnswer } from '@/lib/insights/types'
import { CvesTab } from './CvesTab'

const C = new Proxy({}, { get: () => '#3b82f6' }) as ChartColors

const answer: CvesAnswer = {
  kpis: { total: 1, kev: 0, epss50: 0, poc: 0, noIntel: 1, corroborated: 0, proven: 0 }, evidence: [], next: null, truncated: false,
  rows: [{ id: 'CVE-2099-00001', cvss: 7.5, severity: 'high', kev: null, epss: null, has_poc: null, has_template: null, intelAt: null, cwe: null, cweName: null,
    techNodeId: '1', tech: 'Synthetic httpd', version: '1.0', hosts: ['app.example.com'], hostCount: 1, grade: 'association', citedBy: [] }],
  techs: [], ladder: [], cwes: [], scatter: [], severityGrade: [], hostsTop: [],
}

let fetchMock: ReturnType<typeof vi.fn>
const cveReads = () => fetchMock.mock.calls
  .map(([u]) => new URL(String(u), 'http://redamon.test'))
  .filter(u => u.pathname === '/api/insights/cves')
  .map(u => u.searchParams.get('q'))

async function wait(ms: number) { await act(async () => { await vi.advanceTimersByTimeAsync(ms) }) }

beforeEach(() => {
  vi.useFakeTimers()
  fetchMock = vi.fn(async () => new Response(JSON.stringify(answer)))
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('the CVE search box', () => {
  test('typing reads the CVEs once per pause, never a prefix of the term', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={client}><CvesTab projectId="p1" c={C} onOpenFinding={() => {}} /></QueryClientProvider>)
    await wait(50)
    const box = screen.getByLabelText('Search CVEs')
    expect(cveReads()).toEqual([''])

    for (const value of ['h', 'ht', 'htt', 'http', 'httpd']) {
      fireEvent.change(box, { target: { value } })
      await wait(60)
    }
    expect(box).toHaveValue('httpd')
    expect(cveReads()).toEqual([''])

    await wait(400)
    expect(cveReads()).toEqual(['', 'httpd'])
  })
})
