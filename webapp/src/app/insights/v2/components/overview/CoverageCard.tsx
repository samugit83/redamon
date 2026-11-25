'use client'

import { Radar } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { CoverageCounts } from '@/lib/coverageStamps'
import type { InsightsSummary } from '@/lib/insights/types'
import { COVERAGE_BUCKETS } from '@/lib/insights/vocab'
import { Card, Legend, SegBar, ago } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import type { PipelineState, PipelineStatus } from '../../hooks/useInsights'

/** Validated together (stack order): complete | no input | partial | not scanned | failed. */
export const COVERAGE_PARTS: { key: (typeof COVERAGE_BUCKETS)[number]; label: string; token: keyof ChartColors }[] = [
  { key: 'complete', label: 'complete', token: 'chart-cov-complete' },
  { key: 'no_input', label: 'no input', token: 'chart-cov-noinput' },
  { key: 'partial', label: 'partial', token: 'chart-cov-partial' },
  { key: 'not_scanned', label: 'not scanned', token: 'chart-cov-notscanned' },
  { key: 'failed', label: 'failed', token: 'chart-cov-failed' },
]

export const COVERAGE_LABEL: Record<string, string> = { nuclei: 'Nuclei', js_recon: 'JS analysis' }

/** True when any collection source answered "unknown" (the orchestrator could not be read). */
export function anyUnreachable(p: PipelineStatus | undefined): boolean {
  return !!p && Object.values(p).some(v => (v as { reachable?: boolean } | null)?.reachable === false)
}

function PipelineLine({ name, st }: { name: string; st: PipelineState | null | undefined }) {
  const unreachable = (st as { reachable?: boolean } | null)?.reachable === false
  const status = (st as { status?: string } | null)?.status
  const completedAt = (st as { completedAt?: string | null } | null)?.completedAt
  return (
    <div className={cx('kv')}>
      <span className={cx('k')}>{name}</span>
      <span className={cx('v')}>
        {unreachable ? <span className={cx('status', 'unknown')}>unknown · {(st as { code: string }).code}</span>
          : status ? <span className={cx('status', status)}>{status}{completedAt ? ` · ${ago(completedAt)}` : ''}</span>
            : <span className={cx('status', 'unknown')}>unknown</span>}
      </span>
    </div>
  )
}

function CoverageRow({ module, x, c, compact }: { module: string; x: CoverageCounts | undefined; c: ChartColors; compact?: boolean }) {
  const label = COVERAGE_LABEL[module] ?? module
  if (!x || !x.recorded) {
    return (
      <div className={cx('kv')}>
        <span className={cx('k')}>{label}</span>
        <span className={cx('v')}><span className={cx('status', 'unknown')}>coverage not recorded</span></span>
      </div>
    )
  }
  const parts = COVERAGE_PARTS.map(p => ({ label: p.label, value: x[p.key], color: c[p.token] }))
  const total = parts.reduce((s, q) => s + q.value, 0)
  return (
    <div style={{ padding: '10px 16px', borderBottom: '1px solid var(--border-subtle)' }}>
      <div style={{ display: 'flex', fontSize: 12, marginBottom: 6 }}>
        <span className={cx('muted')}>{label} · per base URL</span>
        <span className={cx('num')} style={{ marginLeft: 'auto', fontWeight: 600 }}>{x.complete}/{total}</span>
      </div>
      <SegBar parts={parts} />
      {!compact && <div style={{ marginTop: 6 }}><Legend items={parts.filter(q => q.value)} /></div>}
    </div>
  )
}

export function ReconGapsList({ gaps }: { gaps: InsightsSummary['reconGaps'] }) {
  if (!gaps || (!gaps.gaps.length && !gaps.skippedHosts && !gaps.nucleiTruncated)) return null
  return (
    <div style={{ padding: '10px 16px', fontSize: 11.5 }}>
      <div className={cx('muted')} style={{ marginBottom: 4 }}>What the last recon run could not check</div>
      {gaps.gaps.map((g, i) => (
        <div key={`${g.source}-${i}`} style={{ color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          <span className={cx('mono')} style={{ color: 'var(--text-primary)' }}>{g.source}</span>
          {g.module ? ` · ${g.module}` : ''}{g.reason ? ` · ${g.reason}` : ''}{g.hosts ? ` · ${g.hosts} hosts` : ''}
        </div>
      ))}
      {gaps.skippedHosts > 0 && (
        <div style={{ color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          {gaps.skippedHosts} hosts skipped as unreachable; their findings were kept, not re-checked
        </div>
      )}
      {gaps.nucleiTruncated && <div style={{ color: 'var(--text-secondary)', lineHeight: 1.6 }}>Nuclei&apos;s target list was cut at its cap</div>}
    </div>
  )
}

export function CoverageCard({ s, pipelines, pipelineError, c }: {
  s: InsightsSummary; pipelines: PipelineStatus | undefined; pipelineError: boolean; c: ChartColors
}) {
  return (
    <Card icon={Radar} title="Collection & coverage" sub="Source availability and per-host scan coverage. Unknown is never zero." flush>
      {pipelineError ? <div className={cx('kv')}><span className={cx('k')}>Collection status</span><span className={cx('v')}><span className={cx('status', 'unknown')}>unknown · could not be read</span></span></div> : (
        <>
          <PipelineLine name="Recon" st={pipelines?.recon} />
          <PipelineLine name="GVM" st={pipelines?.gvm} />
          <PipelineLine name="GitHub hunt" st={pipelines?.githubHunt} />
        </>
      )}
      {s.coverage === null ? (
        <div className={cx('kv')}><span className={cx('k')}>Coverage</span><span className={cx('v')}><span className={cx('status', 'unknown')}>could not be read</span></span></div>
      ) : (
        <>
          <CoverageRow module="nuclei" x={s.coverage.nuclei} c={c} compact />
          <CoverageRow module="js_recon" x={s.coverage.js_recon} c={c} compact />
        </>
      )}
      <ReconGapsList gaps={s.reconGaps} />
    </Card>
  )
}
