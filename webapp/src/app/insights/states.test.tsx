/**
 * Every state of plan §3's table, as the page says it: never triaged (a calm
 * brief, never an all-clear), triaged without a run record, a partial run, a
 * run in progress, an unreachable orchestrator, coverage not recorded, intel
 * not looked up, below raw-data access, no chains, graph:read without
 * triage:read, and a never-triaged Findings tab. Plus the ARIA tabs and the
 * worklist's reconciliation footer.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { ChainsAnswer, CvesAnswer, FindingsCharts, InsightsSummary } from '@/lib/insights/types'
import type { TriageFinding } from '@/lib/triage/layers'

const h = vi.hoisted(() => ({
  chains: undefined as unknown, cves: undefined as unknown, charts: undefined as unknown,
}))
vi.mock('next/link', () => ({ default: ({ href, children, ...p }: { href: string; children: ReactNode }) => <a href={href} {...p}>{children}</a> }))
vi.mock('@/components/ui', () => ({
  WikiInfoButton: () => null,
  Drawer: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}))
vi.mock('./hooks/useInsights', () => ({
  useChains: () => ({ data: h.chains, isLoading: false, isError: false }),
  useCves: () => ({ data: h.cves, isLoading: false, isError: false, isFetching: false }),
  useFindingsCharts: () => ({ data: h.charts, isLoading: false, isError: false }),
}))

import { RunChip, InsightsHeader } from './components/InsightsHeader'
import { DecisionBrief } from './components/DecisionBrief'
import { CoverageCard } from './components/overview/CoverageCard'
import { ChainsTab } from './components/chains/ChainsTab'
import { CvesTab } from './components/cves/CvesTab'
import { FindingsTab } from './components/findings/FindingsTab'
import { InsightsTabs } from './components/InsightsTabs'
import { Worklist } from './components/findings/Worklist'
import { toWorkRow } from './components/findings/rows'
import { parseInsightsUrl } from './insightsUrl'
import { DispositionCards } from './components/DispositionCards'
import type { ChartColors } from '@/app/insights/utils/chartTheme'

afterEach(cleanup)

const C = new Proxy({}, { get: () => '#3b82f6' }) as ChartColors

function summary(over: Partial<InsightsSummary> = {}): InsightsSummary {
  return {
    run: { id: 'run-1', status: 'completed', startedAt: '2026-11-24T20:00:00Z', finishedAt: '2026-11-24T21:00:00Z', scoreModelVersion: 'v3.12.0' },
    liveRun: null, triaged: true, total: 12,
    disposition: { reportable: 2, candidate: 7, info: 2, excluded: 1 },
    blockers: [{ blocker: 'reachable now unknown', count: 5 }, { blocker: 'not triaged yet', count: 2 }],
    judged: { personFalsePositive: 1, resolved: 0, aiFlagged: 1 }, infoSplit: { publicKeys: 1 },
    sections: [8, 2, 1, 1], tiers: { T1: 2, T2: 3, T3: 2, T4: 1 }, reportableTiers: { T1: 2, T2: 0, T3: 0, T4: 0 },
    decidedBy: { rules: 8, review: 1, person: 1 }, leadsPending: 3, stale: 1, muted: 2, agentFindings: { total: 0, reportable: 0 }, flow: [],
    cveSignals: { evidence: 2, kev: 1, epss50: 1, corroborated: 3, associationOnly: 9 },
    coverage: { nuclei: { recorded: true, complete: 3, partial: 1, no_input: 0, failed: 0, not_scanned: 1 }, js_recon: { recorded: false } },
    reconGaps: null, chains: 1, boardRead: true, access: { level: 'owner', raw: true },
    ...over,
  }
}

describe('the run chip', () => {
  test('never triaged', () => {
    render(<RunChip s={summary({ triaged: false, run: null })} />)
    expect(screen.getByText(/No triage run yet/)).toBeInTheDocument()
  })
  test('triaged, no TriageRun row (an import, or runs trimmed)', () => {
    render(<RunChip s={summary({ run: null })} />)
    expect(screen.getByText(/Triaged · run record not kept/)).toBeInTheDocument()
  })
  test('latest run completed_partial', () => {
    render(<RunChip s={summary({ run: { ...summary().run!, status: 'completed_partial' } })} />)
    expect(screen.getByText(/· partial/)).toBeInTheDocument()
    expect(screen.getByText(/score model v3\.12\.0/)).toBeInTheDocument()
  })
  test('a run in progress', () => {
    render(<RunChip s={summary({ liveRun: { status: 'running', phase: 'review', progress: 40, startedAt: '2026-11-25T09:00:00Z' } })} />)
    expect(screen.getByText(/Triage running · review/)).toBeInTheDocument()
  })
})

describe('the decision brief', () => {
  test('never triaged: calm, and zero reportable is not an all-clear; the orchestrator step only when unreachable', () => {
    const nothing = { triaged: false, disposition: { reportable: 0, candidate: 9, info: 1, excluded: 0 } }
    const { rerender } = render(<DecisionBrief s={summary(nothing)} sourceUnreachable={false} />)
    expect(screen.getByText('Nothing here has been triaged yet')).toBeInTheDocument()
    expect(screen.getByText(/Zero reportable findings is not an all-clear/)).toBeInTheDocument()
    expect(screen.queryByText(/recon orchestrator/)).toBeNull()
    rerender(<DecisionBrief s={summary(nothing)} sourceUnreachable />)
    expect(screen.getByText(/recon orchestrator/)).toBeInTheDocument()
  })
  test('never triaged, with findings the agent proved: they are ready, and the rest was never checked', () => {
    const d = { reportable: 7, candidate: 9, info: 1, excluded: 0 }
    render(<DecisionBrief s={summary({ triaged: false, disposition: d, total: 17 })} sourceUnreachable={false} />)
    expect(screen.getByText('7 findings are ready for the report; nothing has been triaged yet')).toBeInTheDocument()
    expect(screen.getByText(/This is not the whole picture/)).toBeInTheDocument()
    expect(screen.queryByText(/Zero reportable/)).toBeNull()
  })
  test('the Reportable card: none proven, proven before a run, and ranked', () => {
    const d = { reportable: 7, candidate: 9, info: 1, excluded: 0 }
    const none = { T1: 0, T2: 0, T3: 0, T4: 0 }
    const { rerender } = render(<DispositionCards s={summary({ disposition: { ...d, reportable: 0 }, reportableTiers: none })} onOpen={() => {}} />)
    expect(screen.getByText('None proven yet')).toBeInTheDocument()
    rerender(<DispositionCards s={summary({ disposition: d, reportableTiers: none })} onOpen={() => {}} />)
    expect(screen.getByText('Not ranked yet')).toBeInTheDocument()
    expect(screen.queryByText('None proven yet')).toBeNull()
    rerender(<DispositionCards s={summary({ disposition: d, reportableTiers: { ...none, T1: 7 } })} onOpen={() => {}} />)
    expect(screen.queryByText('Not ranked yet')).toBeNull()
  })
  test('triaged: what is proven, the top gap other than "not triaged yet", never an all-clear', () => {
    render(<DecisionBrief s={summary()} sourceUnreachable={false} />)
    expect(screen.getByText('2 findings are ready for the report')).toBeInTheDocument()
    expect(screen.getAllByText(/reachable now unknown/).length).toBeGreaterThan(0)
    expect(screen.getByText(/Zero reportable never means all-clear/)).toBeInTheDocument()
  })
  test('an unreadable disposition claims nothing', () => {
    render(<DecisionBrief s={summary({ disposition: null })} sourceUnreachable={false} />)
    expect(screen.getByText('The findings could not be counted')).toBeInTheDocument()
  })
})

describe('collection and coverage', () => {
  test('an unreachable orchestrator reads "unknown · <code>", never idle; unrecorded coverage says so', () => {
    render(<CoverageCard s={summary()} c={C} pipelineError={false}
      pipelines={{ recon: { reachable: false, code: 'orchestrator_unreachable' }, gvm: { status: 'idle' }, githubHunt: { status: 'completed' } }} />)
    expect(screen.getByText('unknown · orchestrator_unreachable')).toBeInTheDocument()
    expect(screen.getByText('coverage not recorded')).toBeInTheDocument()
    expect(screen.getByText('3/5')).toBeInTheDocument()
  })
})

describe('below raw-data access', () => {
  test('the access chip says the raw data is hidden', () => {
    render(<InsightsHeader projectId="p1" name="Synthetic" mode="domain" target="example.test" summary={summary({ access: { level: 'read', raw: false } })}
      projects={[{ value: 'p1', label: 'Synthetic' }]} onProject={() => {}} onPortfolio={() => {}} onRefresh={() => {}} />)
    expect(screen.getByText(/Viewer · raw data hidden/)).toBeInTheDocument()
  })

  test('the chains keep their structure; their content reads "hidden below raw-data access"', () => {
    h.chains = {
      raw: false,
      kpis: { chains: 1, active: 0, completed: 1, aborted: 0, steps: 2, ok: 1, failed: 1, findings: 1, confirms: 1, confirmsProof: 1, promoted: 0 },
      chains: [{ chainId: 'c1', title: 'A synthetic chain', status: 'completed', pathType: 'cve_exploit', phases: ['informational'], steps: 2, ok: 1, findings: 1, failures: 1, boardFindings: 0, updatedAt: null }],
      findingTypes: [{ type: 'vulnerability_confirmed', count: 1, proof: true }],
      failures: [{ chainId: 'c1', chain: 'A synthetic chain', type: 'exploit_failed', tool: 'execute_curl', lesson: null }],
      tools: [], activity: [],
    } satisfies ChainsAnswer
    render(<ChainsTab projectId="p1" raw={false} c={C} onOpenFinding={() => {}} />)
    expect(screen.getByText('A synthetic chain')).toBeInTheDocument()
    expect(screen.getAllByText('hidden below raw-data access').length).toBeGreaterThan(0)
    expect(screen.getByText(/Your access is below raw data/)).toBeInTheDocument()
  })
})

describe('no chains', () => {
  test('says so', () => {
    h.chains = { raw: true, kpis: { chains: 0, active: 0, completed: 0, aborted: 0, steps: 0, ok: 0, failed: 0, findings: 0, confirms: 0, confirmsProof: 0 }, chains: [], findingTypes: [], failures: [], tools: [], activity: [] }
    render(<ChainsTab projectId="p1" raw c={C} onOpenFinding={() => {}} />)
    expect(screen.getByText('No agent chains in this project')).toBeInTheDocument()
  })
})

describe('intel not looked up', () => {
  test('a CVE no run looked up reads "intel not looked up", never 0', () => {
    h.cves = {
      kpis: { total: 1, kev: 0, epss50: 0, poc: 0, noIntel: 1, corroborated: 0, proven: 0 }, evidence: [], next: null, truncated: false,
      rows: [{ id: 'CVE-2099-00001', cvss: 7.5, severity: 'high', kev: null, epss: null, has_poc: null, has_template: null, intelAt: null, cwe: null, cweName: null,
        techNodeId: '1', tech: 'Synthetic httpd', version: '1.0', hosts: ['app.example.test'], hostCount: 1, grade: 'association', citedBy: [] }],
      techs: [], ladder: [], cwes: [], scatter: [], severityGrade: [{ severity: 'High', association: 1, scanner: 0, proven: 0 }], hostsTop: [],
    } satisfies CvesAnswer
    render(<CvesTab projectId="p1" c={C} onOpenFinding={() => {}} />)
    expect(screen.getByText('intel not looked up')).toBeInTheDocument()
    expect(screen.getByText(/intel not looked up, not zero/)).toBeInTheDocument()
  })
})

describe('graph:read without triage:read', () => {
  test('the Findings tab shows the access notice instead of the worklist and its charts', () => {
    render(<FindingsTab projectId="p1" s={summary({ boardRead: false })} rows={[]} boardState="forbidden" boardTotal={0} leadsKnown={false}
      state={parseInsightsUrl(new URLSearchParams('view=findings'))} set={() => {}} onOpen={() => {}} c={C} />)
    expect(screen.getByText(/The worklist needs Priority Board read access/)).toBeInTheDocument()
  })
})

describe('never triaged, Findings tab', () => {
  test('the ranked charts say no ranked finding yet, no final values yet, no fix groups yet', () => {
    h.charts = {
      ranked: 0, tierDisp: [], blockers: [], decidedBy: { rules: 0, review: 0, person: 0 }, ai: { real: 0, doubtful: 0, unclear: 0, false_positive: 0 },
      aiFlagged: 0, scatter: [], hist: Array.from({ length: 20 }, (_, i) => ({ lo: i * 5, count: 0 })),
      byLabel: [{ label: 'Vulnerability', reportable: 0, candidate: 3, info: 0, excluded: 0 }], sources: [{ source: 'nuclei', reportable: 0, candidate: 3, info: 0, excluded: 0 }],
      secretRows: [], fixes: [], hosts: [{ host: 'app.example.test', reportable: 0, candidate: 3, info: 0, total: 3 }],
    } satisfies FindingsCharts
    render(<FindingsTab projectId="p1" s={summary({ triaged: false })} rows={[]} boardState="ok" boardTotal={0} leadsKnown={false}
      state={parseInsightsUrl(new URLSearchParams('view=findings'))} set={() => {}} onOpen={() => {}} c={C} />)
    expect(screen.getAllByText(/No ranked finding yet/).length).toBeGreaterThanOrEqual(3)
    expect(screen.getByText(/No final values yet/)).toBeInTheDocument()
    expect(screen.getByText(/No fix groups yet/)).toBeInTheDocument()
    // The type, tool and host charts still show.
    expect(screen.getByText('Which finding types make up the board?')).toBeInTheDocument()
  })
})

describe('the tabs', () => {
  test('ARIA tabs: one tab stop, arrow keys and Home/End select, aria-controls a panel', () => {
    const onSelect = vi.fn()
    render(<InsightsTabs view="overview" total={12} onSelect={onSelect} />)
    const tabs = screen.getAllByRole('tab')
    expect(tabs.map(t => t.getAttribute('tabindex'))).toEqual(['0', '-1', '-1', '-1', '-1'])
    expect(tabs[0]).toHaveAttribute('aria-controls', 'insights-panel-overview')
    fireEvent.keyDown(tabs[0], { key: 'ArrowRight' })
    expect(onSelect).toHaveBeenLastCalledWith('findings')
    fireEvent.keyDown(tabs[0], { key: 'End' })
    expect(onSelect).toHaveBeenLastCalledWith('chains')
    fireEvent.keyDown(tabs[0], { key: 'ArrowLeft' })
    expect(onSelect).toHaveBeenLastCalledWith('chains')
  })
})

describe('the worklist footer', () => {
  test('reconciles the board total: counted + leads for the agent + no longer reported', () => {
    const base = { severity: 'high', source: 'nuclei', triage_status: 'unreviewed', triage_confidence: null, triage_reason: null, label: 'Vulnerability' }
    const rows = [
      { ...base, id: 'a', name: 'a', section: 0, triage_run_id: 'r', triage_tier: 'T1', triage_disposition: 'reportable', triage_tier_rule: 'proven' },
      { ...base, id: 'lead', name: 'lead', section: 1, agent_lead: true },
      { ...base, id: 'gone', name: 'gone', section: 0, triage_run_id: 'r', stale_since: '2026-11-01T00:00:00Z' },
    ] as TriageFinding[]
    render(<Worklist projectId="p1" rows={rows.map(toWorkRow)} boardTotal={3} showLeadsToggle s={summary({ total: 1, leadsPending: 1, stale: 1 })}
      state={parseInsightsUrl(new URLSearchParams('view=findings'))} set={() => {}} onOpen={() => {}} />)
    expect(screen.getByText(/1 of 1 rows shown · board total 3 = 1 counted \+ 1 leads for the agent \+ 1 no longer reported/)).toBeInTheDocument()
    expect(screen.getByText(/Show 1 leads for the agent \(not counted\)/)).toBeInTheDocument()
    expect(screen.queryByText('gone')).toBeNull()
  })
})

describe('the RedAmon agent\'s own findings on the page', () => {
  test('the Reportable card says how many the RedAmon agent found', () => {
    render(<DispositionCards s={summary({ agentFindings: { total: 4, reportable: 2 } })} onOpen={() => {}} />)
    expect(screen.getByTestId('reportable-by-agent')).toHaveTextContent('2 found by the RedAmon agent')
  })

  test('no reportable agent finding, no line', () => {
    render(<DispositionCards s={summary({ agentFindings: { total: 3, reportable: 0 } })} onOpen={() => {}} />)
    expect(screen.queryByTestId('reportable-by-agent')).toBeNull()
  })

  test('the chain table has a Board findings column and the agent figure says how many are on the board', () => {
    h.chains = {
      raw: true,
      kpis: { chains: 1, active: 0, completed: 1, aborted: 0, steps: 1, ok: 1, failed: 0, findings: 2, confirms: 0, confirmsProof: 0, promoted: 3 },
      chains: [{ chainId: 'c1', title: 'A synthetic chain', status: 'completed', pathType: null, phases: [], steps: 1, ok: 1, findings: 2, failures: 0, boardFindings: 3, updatedAt: null }],
      findingTypes: [], failures: [], tools: [], activity: [],
    } satisfies ChainsAnswer
    render(<ChainsTab projectId="p1" raw c={C} onOpenFinding={() => {}} />)
    expect(screen.getByRole('columnheader', { name: 'Board findings' })).toBeInTheDocument()
    const row = screen.getByText('A synthetic chain').closest('tr')!
    expect(row.textContent).toContain('3')
    expect(screen.getByText(/3 on the Priority Board as RedAmon agent findings/)).toBeInTheDocument()
  })

  test('a CVE an agent finding cites says so, and the grade explains what "scanner" covers', () => {
    h.cves = {
      kpis: { total: 1, kev: 0, epss50: 0, poc: 0, noIntel: 1, corroborated: 1, proven: 0 }, evidence: [], next: null, truncated: false,
      rows: [{ id: 'CVE-2099-00002', cvss: 7.5, severity: 'high', kev: null, epss: null, has_poc: null, has_template: null, intelAt: null, cwe: null, cweName: null,
        techNodeId: '1', tech: 'Synthetic httpd', version: '1.0', hosts: [], hostCount: 0, grade: 'scanner',
        citedBy: [{ findingId: 'agent-1', label: 'Vulnerability', source: 'agent', disposition: 'candidate' }] }],
      techs: [], ladder: [], cwes: [], scatter: [], severityGrade: [], hostsTop: [],
    } satisfies CvesAnswer
    render(<CvesTab projectId="p1" c={C} onOpenFinding={() => {}} />)
    const row = document.querySelector('[data-cve="CVE-2099-00002"]')!
    expect(row.textContent).toContain('cited by 1 · RedAmon agent')
    expect(row.querySelector('[title="Cited by a finding (a scanner or the RedAmon agent)"]')).not.toBeNull()
  })
})
