'use client'

/**
 * Insights: what is proven, what needs validation, where to look next.
 *
 * One counted set (plan §3) behind every number; the Priority Board's own rows
 * and words for the worklist; read-only throughout. Every view, filter and the
 * open finding live in the URL (insightsUrl.ts).
 */
import { useCallback, useEffect, useMemo } from 'react'
import { useRouter } from 'next/navigation'
import { TrendingUp } from 'lucide-react'
import { ApiError, errorMessage } from '@/lib/apiError'
import { useProject } from '@/providers/ProjectProvider'
import { useProjects, type ProjectListItem } from '@/hooks/useProjects'
import { projectTargetLabel } from '@/lib/projectSummary'
import { slotEntries } from '@/lib/corePlugins/runtime'
import type { Disposition } from '@/lib/triage/disposition'
import { CoreSlotPart } from '@/components/coreSlots/CoreSlot'
import { useInsightsUrl } from './hooks/useInsightsUrl'
import {
  useCves, usePipelineStatus, useRefreshInsights, useSummary, useSurface, useTriageFindings,
} from './hooks/useInsights'
import { drillPatch, insightsHref, type InsightsState, type StatePatch, type View } from './insightsUrl'
import { Card, useChartColors } from './ui/primitives'
import { cx } from './ui/cx'
import { InsightsHeader, MODE_LABEL, modeOf } from './components/InsightsHeader'
import { DecisionBrief } from './components/DecisionBrief'
import { DispositionCards, ScopeNote } from './components/DispositionCards'
import { InsightsTabs } from './components/InsightsTabs'
import { Overview } from './components/overview/Overview'
import { anyUnreachable } from './components/overview/CoverageCard'
import { FindingsTab } from './components/findings/FindingsTab'
import { FindingDrawer, type ProofInfo } from './components/findings/FindingDrawer'
import { knowsLeads, toWorkRow, type WorkRow } from './components/findings/rows'
import { CvesTab } from './components/cves/CvesTab'
import { SurfaceTab } from './components/surface/SurfaceTab'
import { ChainsTab } from './components/chains/ChainsTab'
import { PortfolioView } from './components/portfolio/PortfolioView'
import styles from './insights.module.css'

export function InsightsPage() {
  const [state, set, base] = useInsightsUrl()
  const { projectId, currentProject, isLoading, userId } = useProject()
  const projectsQuery = useProjects(userId ?? undefined, { enabled: !!userId })
  const projects = projectsQuery.data ?? []
  const router = useRouter()

  // The portfolio needs no current project; the project view does.
  if (state.portfolio) {
    return (
      <div className={styles.root}>
        <main className={cx('ins-scroll')}>
          <div className={cx('ins-page')}>
            <PortfolioView state={state} projects={projects} listState={projectsQuery.isPending ? 'loading' : projectsQuery.isError ? 'error' : 'ok'}
              onOpen={id => set({ portfolio: false, project: id, view: 'overview', projects: null })}
              onBack={() => set({ portfolio: false, projects: null })} />
          </div>
        </main>
      </div>
    )
  }
  if (!isLoading && !projectId) {
    return (
      <div className={styles.root}>
        <main className={cx('ins-scroll')}>
          <div className={cx('ins-page')}>
            <div className={cx('empty')}>
              <TrendingUp size={40} />
              <b>No project selected</b>
              Select a project from the header to see what is proven and what needs validation.
              <button type="button" className={cx('btn', 'primary')} onClick={() => router.push('/projects')}>Go to Projects</button>
              <button type="button" className={cx('btn')} onClick={() => set({ portfolio: true })}>View portfolio</button>
            </div>
          </div>
        </main>
      </div>
    )
  }
  if (!projectId || !currentProject) {
    return <div className={styles.root}><div className={cx('loading')}>Opening the project…</div></div>
  }
  return (
    <ProjectInsights key={projectId} projectId={projectId} project={currentProject} projects={projects}
      state={state} set={set} base={base} />
  )
}

/** The panels drawn from the summary; CVEs and Chains have reads of their own. */
const SUMMARY_VIEWS: ReadonlySet<View> = new Set<View>(['overview', 'findings', 'surface'])

type ProjectRow = Pick<ProjectListItem, 'id' | 'name' | 'ipMode' | 'domainBatchMode'>

function ProjectInsights({ projectId, project, projects, state, set, base }: {
  projectId: string
  project: NonNullable<ReturnType<typeof useProject>['currentProject']>
  projects: ProjectRow[]
  state: InsightsState
  set: (p: StatePatch, o?: { replace?: boolean }) => void
  base: string
}) {
  const c = useChartColors()
  const refresh = useRefreshInsights()
  const summary = useSummary(projectId)
  const s = summary.data
  const boardAllowed = s ? s.boardRead : true
  const board = useTriageFindings(projectId, boardAllowed)
  const pipelines = usePipelineStatus(projectId)
  const needsSurface = state.view === 'overview' || state.view === 'surface'
  const surface = useSurface(needsSurface ? projectId : null)
  // The proof list (with where each proof came from) names the proof source on rows and in the drawer.
  const proofRead = useCves(projectId, 'all', '', 0)
  const proofKinds = useMemo(() => new Map((proofRead.data?.evidence ?? []).map(e => [e.findingId, e.kind])), [proofRead.data])

  const boardForbidden = !boardAllowed || (board.error instanceof ApiError && board.error.status === 403)
  const boardState: 'ok' | 'loading' | 'forbidden' | 'error' = boardForbidden ? 'forbidden'
    : board.isLoading ? 'loading' : board.isError ? 'error' : 'ok'
  const rows = useMemo<WorkRow[]>(() => (board.data?.findings ?? []).map(toWorkRow), [board.data])
  const leadsKnown = useMemo(() => knowsLeads(board.data?.findings ?? []), [board.data])

  const go = useCallback((view: View, patch: StatePatch = {}) => set({ view, finding: null, ...patch }), [set])
  const findings = useCallback((filters: { label?: string | null; disp?: Disposition | null; host?: string | null; blocker?: string | null; leads?: boolean } = {}) => {
    set({ view: 'findings', ...drillPatch(filters) })
  }, [set])
  const openFinding = useCallback((r: WorkRow) => set({ finding: r.f.id }), [set])

  // The open finding: a board row of this project (a lead or a stale row included).
  const openRow = state.finding ? (board.data?.findings ?? []).find(f => f.id === state.finding) ?? null : null
  const evidence = proofRead.data?.evidence?.find(e => e.findingId === state.finding)
  const proof: ProofInfo | null = evidence ? { kind: evidence.kind, text: evidence.text, cves: evidence.cves } : null

  useEffect(() => {
    // A finding link that names no row of this board (gone, muted, another project) closes quietly.
    if (state.finding && board.data && !openRow) set({ finding: null }, { replace: true })
  }, [state.finding, board.data, openRow, set])

  const options = projects.map(p => ({ value: p.id, label: `${p.name} · ${MODE_LABEL[modeOf(p)]}` }))
  if (!options.some(o => o.value === projectId)) options.unshift({ value: projectId, label: project.name })
  const mode = modeOf(project)
  const target = project.targetLabel || projectTargetLabel(project) || project.targetDomain || ''
  const unreachable = anyUnreachable(pipelines.data) || pipelines.isError

  return (
    <div className={styles.root}>
      <main className={cx('ins-scroll')}>
        <div className={cx('ins-page')}>
          <InsightsHeader projectId={projectId} name={project.name} mode={mode} target={target} summary={s}
            projects={options} onRefresh={() => refresh(projectId)} onPortfolio={() => set({ portfolio: true, projects: null })}
            onProject={id => set({ project: id, view: 'overview', ...drillPatch({}) })} />
          {summary.isError && !s && (
            <div className={cx('callout')} role="alert" style={{ margin: '12px 0 0' }}>
              <b>Insights could not read this project.</b> {errorMessage(summary.error, 'The summary failed.')}
            </div>
          )}
          {s ? (
            <>
              <DecisionBrief s={s} sourceUnreachable={unreachable} />
              <DispositionCards s={s} onOpen={d => findings({ disp: d })} />
              <ScopeNote s={s} />
            </>
          ) : summary.isLoading && <div className={cx('loading')}>Reading the project…</div>}
          {/* The tabs never wait for the summary (the slowest read): CVEs and Chains read on their own,
              the other panels hold their place until it answers. */}
          <InsightsTabs view={state.view} total={s?.total ?? null} onSelect={v => go(v)} />
          <div className={cx('view')} role="tabpanel" id={`insights-panel-${state.view}`} aria-labelledby={`insights-tab-${state.view}`}>
            {state.view === 'cves' && <CvesTab projectId={projectId} c={c} onOpenFinding={id => set({ finding: id })} />}
            {state.view === 'chains' && (
              <ChainsTab projectId={projectId} raw={s?.access.raw} c={c} onOpenFinding={id => set({ finding: id })} />
            )}
            {!s && SUMMARY_VIEWS.has(state.view) && summary.isLoading && (
              <Card><div className={cx('loading')} aria-busy="true">Loading this view…</div></Card>
            )}
            {s && state.view === 'overview' && (
              <Overview projectId={projectId} s={s} rows={rows} boardState={boardState} c={c} proofKinds={proofKinds}
                surface={surface.data} surfaceState={surface.isLoading ? 'loading' : surface.isError ? 'error' : 'ok'}
                pipelines={pipelines.data} pipelineError={pipelines.isError}
                nav={{ findings, openFinding, cves: () => go('cves'), surface: () => go('surface') }} />
            )}
            {s && state.view === 'findings' && (
              <FindingsTab projectId={projectId} s={s} rows={rows} boardState={boardState}
                boardTotal={board.data?.total ?? rows.length} leadsKnown={leadsKnown} state={state} set={set}
                onOpen={openFinding} proofKinds={proofKinds} c={c} />
            )}
            {s && state.view === 'surface' && (
              <SurfaceTab projectId={projectId} s={s} surface={surface.data} state={surface.isLoading ? 'loading' : surface.isError ? 'error' : 'ok'} c={c} />
            )}
            {state.view === 'overview' && slotEntries('insights.sections').map(entry => (
              <Card key={entry.id} title={entry.label}><CoreSlotPart entry={entry} projectId={projectId} /></Card>
            ))}
          </div>
        </div>
      </main>
      {openRow && (
        <FindingDrawer projectId={projectId} row={openRow} proof={proof} onClose={() => set({ finding: null })}
          onOpenFinding={id => set({ finding: id })}
          shareUrl={typeof window === 'undefined' ? '' : `${window.location.origin}${insightsHref(base, { ...state, project: projectId })}`} />
      )}
    </div>
  )
}
