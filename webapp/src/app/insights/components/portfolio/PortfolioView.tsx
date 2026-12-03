'use client'

import { useMemo, useState } from 'react'
import { useQueries } from '@tanstack/react-query'
import { queryClass } from '@/lib/queryKeys'
import { AlertTriangle, ArrowLeft, ArrowUpRight, CircleDashed, Flame, Info, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { fetchJson } from '@/lib/apiError'
import type { ProjectListItem } from '@/hooks/useProjects'
import { projectTargetLabel } from '@/lib/projectSummary'
import type { InsightsSummary } from '@/lib/insights/types'
import { DISPOSITION_TITLE, DISPOSITIONS } from '@/lib/insights/vocab'
import { Select, activate, ago, dispColor, fmt, useChartColors } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import type { InsightsState } from '../../insightsUrl'
import { ChartCard, HStack } from '../charts/ChartKit'
import { MODE_ICON, MODE_LABEL, modeOf, type ProjectMode } from '../InsightsHeader'

/** At most this many summary reads in flight: the portfolio must not stampede the graph. */
export const PORTFOLIO_CONCURRENCY = 4

/** A queue that runs at most `n` tasks at once, in order. */
export function createLimiter(n: number) {
  let running = 0
  const queue: (() => void)[] = []
  const next = () => {
    if (running >= n || !queue.length) return
    running++
    queue.shift()!()
  }
  return function limit<T>(task: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      queue.push(() => {
        task().then(resolve, reject).finally(() => { running--; next() })
      })
      next()
    })
  }
}

const limiter = createLimiter(PORTFOLIO_CONCURRENCY)

/**
 * The projects a portfolio link names, intersected with the list the server
 * scoped to the person (visibleProjects) BEFORE any read: an id the person
 * cannot open, or one that no longer exists, is never asked for.
 */
export function portfolioProjects<P extends { id: string }>(visible: P[], requested: string[] | null): P[] {
  if (!requested) return visible
  const wanted = new Set(requested)
  return visible.filter(p => wanted.has(p.id))
}

/** Blocks the summary could not read: "unknown" is never zero, and a project with any is flagged. */
export function unknownBlocks(s: InsightsSummary): number {
  const keys: (keyof InsightsSummary)[] = ['disposition', 'judged', 'flow', 'leadsPending', 'cveSignals', 'coverage']
  return keys.filter(k => s[k] === null).length + (s.triaged === null ? 1 : 0)
}

interface Row { project: ProjectListItem; mode: ProjectMode; target: string; s: InsightsSummary | undefined; error: unknown; loading: boolean }

export function PortfolioView({ state, projects, listState, onOpen, onBack }: {
  state: InsightsState; projects: ProjectListItem[]; listState: 'ok' | 'loading' | 'error'
  onOpen: (id: string) => void; onBack: () => void
}) {
  const c = useChartColors()
  const [q, setQ] = useState('')
  const [mode, setMode] = useState('')
  const scoped = useMemo(() => portfolioProjects(projects, state.projects), [projects, state.projects])
  const results = useQueries({
    queries: scoped.map(p => ({
      queryKey: ['insights-v2', 'summary', p.id],
      queryFn: () => limiter(() => fetchJson<InsightsSummary>(`/api/insights/summary?projectId=${encodeURIComponent(p.id)}`, undefined, 'Insights could not read this project')),
      ...queryClass.project,
      retry: 1,
    })),
  })
  const all: Row[] = scoped.map((p, i) => ({
    project: p, mode: modeOf(p), target: projectTargetLabel(p) || p.targetDomain || '',
    s: results[i]?.data, error: results[i]?.error, loading: !!results[i]?.isLoading,
  }))
  const rows = all.filter(r => (!mode || r.mode === mode) &&
    (!q || `${r.project.name} ${r.target} ${(r.project.domainBatchHosts ?? []).join(' ')} ${(r.project.targetIps ?? []).join(' ')} ${r.project.description ?? ''}`
      .toLowerCase().includes(q.toLowerCase())))
  const read = rows.filter(r => r.s)
  const triaged = read.filter(r => r.s!.triaged)
  const sum = (fn: (s: InsightsSummary) => number | null | undefined) =>
    read.reduce((n, r) => n + (fn(r.s!) ?? 0), 0)
  const attention = rows.filter(r => r.error || (r.s && (!r.s.triaged || unknownBlocks(r.s) > 0))).length
  const failed = rows.filter(r => r.error).length
  const disp = DISPOSITIONS.map(k => ({ key: k, label: DISPOSITION_TITLE[k], color: dispColor(c, k) }))
  const chartRows = read.filter(r => r.s!.disposition).map(r => ({ name: r.project.name, id: r.project.id, ...r.s!.disposition! }))
  const sorted = [...rows].sort((a, b) => (b.s?.disposition?.reportable ?? -1) - (a.s?.disposition?.reportable ?? -1) ||
    (b.s?.tiers?.T1 ?? -1) - (a.s?.tiers?.T1 ?? -1) || a.project.name.localeCompare(b.project.name))
  const refresh = () => { for (const r of results) void r.refetch() }
  return (
    <>
      <div className={cx('eyebrow')}>Insights · Portfolio</div>
      <div className={cx('ins-titlebar')} style={{ marginTop: 4 }}>
        <h1 className={cx('ins-title')}>Exposure across your projects</h1>
        <span className={cx('grow')} />
        <button type="button" className={cx('btn')} onClick={onBack}><ArrowLeft size={13} />Back to project</button>
        <button type="button" className={cx('btn')} onClick={refresh}><RefreshCw size={13} />Refresh portfolio</button>
      </div>
      <p className={cx('muted')} style={{ margin: '4px 0 0', fontSize: 13 }}>
        Proof, validation gaps and coverage for every project you can open (the project list is scoped server-side). Each figure sums per-project records; shared assets and CVEs are not deduplicated.
      </p>
      <div className={cx('ins-scopebar')} style={{ marginTop: 14 }}>
        <label className={cx('search')} style={{ maxWidth: 420 }}><Search size={13} />
          <input aria-label="Search projects" placeholder="Project name, target, batch host or description…" value={q} onChange={e => setQ(e.target.value)} />
        </label>
        <Select label="Target mode" value={mode} onChange={setMode}
          options={[{ value: '', label: 'All' }, { value: 'domain', label: 'Single domain' }, { value: 'batch', label: 'Domain batch' }, { value: 'ip', label: 'IP targets' }]} />
        <span className={cx('faint')} style={{ fontSize: 11.5 }}>
          {rows.length} projects · {triaged.length} with a triage run · {failed} could not be read
        </span>
      </div>
      {listState === 'error' && <div className={cx('callout')} role="alert" style={{ margin: '12px 0 0' }}><b>The project list could not be read.</b></div>}
      {listState === 'loading' && <div className={cx('loading')}>Reading your projects…</div>}

      <div className={cx('portfolio-cards')}>
        <div className={cx('pc')}><div className={cx('l')}>Reportable <ShieldCheck size={15} /></div><div className={cx('v')}>{fmt(sum(s => s.disposition?.reportable))}</div><div className={cx('d')}>proven or confirmed · {triaged.length}/{rows.length} projects triaged</div></div>
        <div className={cx('pc')}><div className={cx('l')}>Act now <Flame size={15} /></div><div className={cx('v')}>{fmt(sum(s => s.tiers?.T1))}</div><div className={cx('d')}>ranked T1, counted findings only{read.some(r => r.s!.tiers === null) ? ' · some projects hide board data' : ''}</div></div>
        <div className={cx('pc')}><div className={cx('l')}>Candidates <CircleDashed size={15} /></div><div className={cx('v')}>{fmt(sum(s => s.disposition?.candidate))}</div><div className={cx('d')}>need validation before a report</div></div>
        <div className={cx('pc')}><div className={cx('l')}>Need attention <AlertTriangle size={15} /></div><div className={cx('v')}>{fmt(attention)}</div><div className={cx('d')}>never triaged, unreadable, or with an unknown block</div></div>
      </div>

      <div className={cx('chart-grid')} style={{ marginTop: 16 }}>
        <ChartCard span={12} source="Priority Board" q="Where is the proven exposure?" id="chart-portfolio"
          sub="Findings per project by disposition. Bars are per-project records, not distinct vulnerabilities."
          legend={disp} table={{ cols: ['Project', ...disp.map(x => x.label)], rows: chartRows.map(r => [r.name, ...DISPOSITIONS.map(k => r[k])]), onRow: i => onOpen(chartRows[i].id) }}
          foot="A bar opens that project">
          {chartRows.length ? <HStack c={c} data={chartRows} cat="name" catWidth={200} series={disp} barSize={16} onClick={r => onOpen(String(r.id))} />
            : <div className={cx('empty')}>{rows.length ? 'Reading the projects…' : 'No project to show.'}</div>}
        </ChartCard>
      </div>

      <section className={cx('card')} style={{ marginTop: 16 }} aria-label="Projects and next actions">
        <header className={cx('card-h')}><div><h2 className={cx('card-t')}>Projects and next actions</h2><div className={cx('card-s')}>Ordered by reportable, then Act now. Open a project to see its proof.</div></div></header>
        <div className={cx('tbl-wrap')}>
          <table className={cx('tbl')}>
            <thead><tr>
              <th scope="col">Project · scope</th><th scope="col" className={cx('r')}>Reportable</th><th scope="col" className={cx('r')}>Act now</th>
              <th scope="col" className={cx('r')}>Candidates</th><th scope="col" className={cx('r')}>Not triaged</th><th scope="col">Last triage</th>
              <th scope="col">Nuclei coverage</th><th scope="col" className={cx('r')}>Chains</th><th scope="col">Data availability</th><th aria-label="Open" />
            </tr></thead>
            <tbody>
              {sorted.map(r => {
                const Icon = MODE_ICON[r.mode]
                const s = r.s
                const nu = s?.coverage?.nuclei
                const nuTotal = nu && nu.recorded ? nu.complete + nu.partial + nu.no_input + nu.failed + nu.not_scanned : 0
                const open = () => onOpen(r.project.id)
                const unknown = s ? unknownBlocks(s) : 0
                return (
                  <tr key={r.project.id} className={cx('click')} tabIndex={0} onClick={open} onKeyDown={activate(open)} aria-label={`${r.project.name}: open Insights`} data-project={r.project.id}>
                    <td>
                      <div className={cx('t1')}>{r.project.name}</div>
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginTop: 4 }}>
                        <span className={cx('mode-chip')}><Icon size={11} />{MODE_LABEL[r.mode]}</span>
                        <span className={cx('mono', 'faint')} style={{ fontSize: 11 }}>{r.target}</span>
                      </div>
                    </td>
                    <td className={cx('r', 'num')}>{s?.triaged ? fmt(s.disposition?.reportable) : <span className={cx('faint')} title="never triaged: unknown, not zero">—</span>}</td>
                    <td className={cx('r', 'num')}>{s?.triaged && s.tiers ? (s.tiers.T1 ? <span className={cx('chip', 'T1', 'sm')}>{s.tiers.T1}</span> : 0) : <span className={cx('faint')}>—</span>}</td>
                    <td className={cx('r', 'num')}>{s ? fmt(s.disposition?.candidate) : '—'}</td>
                    <td className={cx('r', 'num')}>{s?.sections ? (s.sections[1] || <span className={cx('faint')}>0</span>) : <span className={cx('faint')}>—</span>}</td>
                    <td className={cx('muted')}>{!s ? '—' : s.run ? ago(s.run.finishedAt ?? s.run.startedAt) : s.triaged ? 'run record not kept' : <span className={cx('status', 'unknown')}>never</span>}</td>
                    <td>{nu && nu.recorded && nuTotal ? <span className={cx('num')}>{Math.round((nu.complete / nuTotal) * 100)}% complete</span> : <span className={cx('faint')}>not recorded</span>}</td>
                    <td className={cx('r', 'num')}>{s ? fmt(s.chains) : '—'}</td>
                    <td>{r.loading ? <span className={cx('faint')}>reading…</span>
                      : r.error ? <span className={cx('status', 'unknown')}>could not be read</span>
                        : unknown ? <span className={cx('status', 'unknown')}>{unknown} {unknown === 1 ? 'block' : 'blocks'} unknown</span>
                          : <span className={cx('status', 'completed')}>all blocks read</span>}</td>
                    <td className={cx('r')}><button type="button" className={cx('open-btn')} tabIndex={-1} aria-hidden="true"><ArrowUpRight size={13} /></button></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <div className={cx('note')} style={{ borderTop: '1px solid var(--border-subtle)' }}>
          <Info size={13} />
          <span><b>What leadership can conclude.</b> Reportable means supported by RedAmon&apos;s proof or a person&apos;s confirmation; candidates still need validation. A project never triaged has no reportable findings because nobody looked, not because it is clean.</span>
        </div>
      </section>
    </>
  )
}
