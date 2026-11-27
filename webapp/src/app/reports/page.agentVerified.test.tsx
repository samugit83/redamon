/**
 * The /reports list shows "N by the RedAmon agent · M demonstrated" from a
 * report's stored metrics when the report holds findings the RedAmon agent
 * recorded itself: the count includes candidates, so it never calls them
 * verified. A report stored before those keys existed shows nothing (a
 * tolerant reader), and so does one with none.
 *
 * Run: npx vitest run src/app/reports/page.agentVerified.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'

const h = vi.hoisted(() => ({ reports: {} as Record<string, unknown> }))

vi.mock('@/hooks/useReports', () => ({ useAllReports: () => h.reports }))
vi.mock('@/hooks/useProjects', () => ({ useProjects: () => ({ data: [{ id: 'p1', name: 'Lab' }] }) }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }) }))
vi.mock('@/components/ui', () => ({
  useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }), WikiInfoButton: () => null,
}))
vi.mock('@/components/shared/FeatureModelGate', () => ({ FeatureModelLine: () => null }))

import ReportsPage from './page'

const report = (metrics: Record<string, unknown>) => ({
  id: 'r1', projectId: 'p1', title: 'Pentest Report', filename: 'r.html', fileSize: 10,
  format: 'html', metrics, hasNarratives: false, createdAt: '2026-10-01T00:00:00Z',
})
const list = (metrics: Record<string, unknown>) => {
  h.reports = {
    reports: [report(metrics)], isLoading: false, error: null, generate: vi.fn(), isGenerating: false,
    generateError: null, deleteReport: vi.fn(), deleteReportAsync: vi.fn(), isDeleting: false,
  }
}

beforeEach(() => list({}))
afterEach(cleanup)

describe('the RedAmon agent chip', () => {
  test('shows the count of the agent\'s findings, with how many it demonstrated', () => {
    list({ riskScore: 40, riskLabel: 'Medium', agentVulnerabilities: 3, agentProven: 1 })
    render(<ReportsPage />)
    const chip = screen.getByTestId('report-agent-findings')
    expect(chip).toHaveTextContent('3 by the RedAmon agent · 1 demonstrated')
    expect(chip.textContent).not.toMatch(/verified/)
  })

  test('a report with none shows no chip', () => {
    list({ riskScore: 40, riskLabel: 'Medium', agentVulnerabilities: 0, agentProven: 0 })
    render(<ReportsPage />)
    expect(screen.queryByTestId('report-agent-findings')).toBeNull()
  })

  test('a report stored before the keys existed shows no chip and still renders its other metrics', () => {
    list({ riskScore: 40, riskLabel: 'Medium', exploitableCount: 2 })
    render(<ReportsPage />)
    expect(screen.queryByTestId('report-agent-findings')).toBeNull()
    expect(screen.getByText('2 exploitable')).toBeInTheDocument()
  })
})
