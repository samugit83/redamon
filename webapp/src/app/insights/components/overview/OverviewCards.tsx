'use client'

import type { CSSProperties } from 'react'
import Link from 'next/link'
import { ArrowRight, Bug, CircleDashed, Crosshair, ExternalLink, Info, Lock, ShieldCheck, Workflow } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { InsightsSummary } from '@/lib/insights/types'
import { LABEL_SHORT, SECTION_NAMES, TIER_NAME, TIERS } from '@/lib/insights/vocab'
import { priorityBoardHref } from '@/app/graph/deepLinks'
import { Card, Legend, SegBar, activate, fmt, tierColor } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { WorkTable } from '../findings/WorkTable'
import type { Target, WorkRow } from '../findings/rows'

/**
 * `reportable` is every counted reportable row, so a list too short to hold them all says how many it
 * left out and opens them: the card above counts them, and none may be out of reach.
 */
export function ActNowTable({ rows, reportable, total, onOpen, onAll, onReportable, proofKinds, boardState }: {
  rows: WorkRow[]; reportable: number; total: number | null; onOpen: (r: WorkRow) => void; onAll: () => void
  onReportable: () => void; proofKinds?: Map<string, string>; boardState: 'ok' | 'loading' | 'forbidden' | 'error'
}) {
  const shown = rows.filter(r => r.disposition === 'reportable').length
  const more = boardState === 'ok' && reportable > shown
  return (
    <Card icon={ShieldCheck} title="Act on these first" flush
      sub="Reportable findings, then Act now and Act soon candidates, in Priority Board order. Open one to read its proof."
      actions={<button type="button" className={cx('link')} onClick={onAll}>All {fmt(total)} findings <ArrowRight size={12} /></button>}
      foot={more ? <>
        <span data-testid="act-now-more">Showing {fmt(shown)} of {fmt(reportable)} reportable findings.</span>
        <span className={cx('grow')} />
        <button type="button" className={cx('link')} onClick={onReportable}>All {fmt(reportable)} reportable <ArrowRight size={12} /></button>
      </> : undefined}>
      {boardState === 'forbidden' ? <BoardAccessNotice />
        : boardState === 'loading' ? <div className={cx('loading')}>Reading the Priority Board…</div>
          : boardState === 'error' ? <div className={cx('err')}>The Priority Board rows could not be read.</div>
            : rows.length ? <WorkTable rows={rows} onOpen={onOpen} proofKinds={proofKinds} />
              : <div className={cx('empty')}><ShieldCheck size={22} /><b>Nothing ranked yet</b>Run triage on the Priority Board to rank these findings.</div>}
    </Card>
  )
}

/** Shown in place of board data to a member who holds graph:read but not triage:read. */
export function BoardAccessNotice() {
  return (
    <div className={cx('notice')} role="note">
      <Lock size={14} />
      <span><b>The worklist needs Priority Board read access.</b> Your access to this project shows the counts and the graph charts, not the board&apos;s rows.</span>
    </div>
  )
}

export function HighSignalTargets({ targets, c, onHost }: { targets: Target[]; c: ChartColors; onHost: (host: string) => void }) {
  return (
    <Card icon={Crosshair} title="High-signal targets" flush
      sub="Hosts and assets carrying reportable or Act now / Act soon findings, by the host the board row names (triage_host, else the finding's parent)."
      actions={<span className={cx('count-pill')}>{targets.length} hosts</span>}>
      {targets.length ? (
        <div className={cx('targets')}>
          {targets.map(t => (
            <div key={t.host} className={cx('target')} role="button" tabIndex={0}
              style={{ '--c': t.T1 ? c['chart-tier-1'] : c['chart-tier-2'] } as CSSProperties}
              onClick={() => onHost(t.host)} onKeyDown={activate(() => onHost(t.host))} aria-label={`${t.host}: open its findings`}>
              <div className={cx('target-host')}><span>{t.host}</span><ArrowRight size={13} /></div>
              <div className={cx('target-meta')}>
                {t.reportable > 0 && <span className={cx('chip', 'reportable', 'sm')}>{t.reportable} reportable</span>}
                {t.T1 > 0 && <span className={cx('chip', 'T1', 'sm')}>{t.T1} T1</span>}
                {t.T2 > 0 && <span className={cx('chip', 'T2', 'sm')}>{t.T2} T2</span>}
                <span className={cx('chip', 'ghost', 'sm')}>{t.labels.map(l => LABEL_SHORT[l] ?? l).join(' · ')}</span>
              </div>
              <div className={cx('target-top')}>{t.top.f.name || t.top.f.id}</div>
            </div>
          ))}
        </div>
      ) : <div className={cx('empty')}>No ranked high-signal target.</div>}
    </Card>
  )
}

export function BoardStatus({ s, c, projectId }: { s: InsightsSummary; c: ChartColors; projectId: string }) {
  const sections = s.sections ?? [0, 0, 0, 0]
  const parts = SECTION_NAMES.map((label, i) => ({ label, value: sections[i], color: c[`chart-cat-${i + 1}` as keyof ChartColors] }))
  const tiers = s.tiers
  const tierMax = Math.max(1, ...TIERS.map(t => tiers?.[t] ?? 0))
  const notHere = (s.leadsPending ?? 0) + (s.stale ?? 0)
  const sub = s.run ? `Run ${s.run.id} · score model ${s.run.scoreModelVersion || 'unknown'}`
    : s.triaged ? 'Triaged; the run record was not kept' : 'No triage run has published results'
  return (
    <Card icon={Workflow} title="Priority Board status" sub={sub} flush
      foot={<>
        <span>Final values · rules {fmt(s.decidedBy?.rules)} · review {fmt(s.decidedBy?.review)} · person {fmt(s.decidedBy?.person)}</span>
        <span className={cx('grow')} />
        <Link className={cx('link')} href={priorityBoardHref(projectId)}>Open <ExternalLink size={11} /></Link>
      </>}>
      <div style={{ padding: '12px 16px 4px' }}>
        <div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>
          The {fmt(s.total)} counted findings by board section (the board also lists {fmt(notHere)} not counted here)
        </div>
        <SegBar parts={parts} tall />
        <div style={{ marginTop: 8 }}><Legend items={parts} /></div>
      </div>
      <div style={{ padding: '10px 16px 12px' }}>
        <div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>Ranked findings by tier</div>
        {TIERS.map(t => (
          <div key={t} style={{ display: 'grid', gridTemplateColumns: '96px 1fr 32px', gap: 10, alignItems: 'center', padding: '3px 0', fontSize: 12 }}>
            <span className={cx('muted')}>{t} · {TIER_NAME[t]}</span>
            <span style={{ height: 6, borderRadius: 99, background: 'var(--bg-tertiary)', overflow: 'hidden' }}>
              <span style={{ display: 'block', height: '100%', width: `${((tiers?.[t] ?? 0) / tierMax) * 100}%`, background: tierColor(c, t), borderRadius: 99 }} />
            </span>
            <span className={cx('num')} style={{ textAlign: 'right', fontWeight: 600 }}>{fmt(tiers?.[t])}</span>
          </div>
        ))}
      </div>
    </Card>
  )
}

export function BlockersCard({ blockers, onBlocker }: { blockers: InsightsSummary['blockers']; onBlocker: (b: string) => void }) {
  return (
    <Card icon={CircleDashed} title="Validation blockers" flush
      sub="What keeps candidates out of a report: the first report gate that failed or could not be told."
      foot={<span>An AI review alone never excludes a finding.</span>}>
      {blockers === null ? <div className={cx('note')}><Info size={13} />Blockers could not be read.</div>
        : blockers.length ? blockers.slice(0, 6).map(b => (
          <div className={cx('kv', 'click')} key={b.blocker} role="button" tabIndex={0}
            onClick={() => onBlocker(b.blocker)} onKeyDown={activate(() => onBlocker(b.blocker))}>
            <span className={cx('k')}>{b.blocker}</span><span className={cx('v')}>{fmt(b.count)}</span><ArrowRight size={12} className={cx('go')} />
          </div>
        )) : <div className={cx('note')}><Info size={13} />No candidate is waiting on a gate.</div>}
    </Card>
  )
}

export function CveSignalsCard({ s, onOpen }: { s: InsightsSummary; onOpen: () => void }) {
  const v = s.cveSignals
  const rows: [string, number | null | undefined, boolean?][] = [
    ['Proof recorded on the target', v?.evidence, true],
    ['KEV CVEs on observed technology', v?.kev],
    ['EPSS ≥ 0.5', v?.epss50],
    ['Scanner hit or proven on the target', v?.corroborated],
    ['Association only', v?.associationOnly],
  ]
  return (
    <Card icon={Bug} title="CVEs & exploit evidence" sub="Proof on the target first, then signals worth validating." flush
      foot={<span>A CVE on a detected version is a lead, not a vulnerability.</span>}>
      {rows.map(([k, n, proof]) => (
        <div className={cx('kv', 'click')} key={k} role="button" tabIndex={0} onClick={onOpen} onKeyDown={activate(onOpen)}>
          <span className={cx('k')}>{k}</span>
          <span className={cx('v', proof && 'proof-ink')}>{v ? fmt(n) : 'unknown'}</span>
          <ArrowRight size={12} className={cx('go')} />
        </div>
      ))}
    </Card>
  )
}
