'use client'

import Link from 'next/link'
import { Boxes, ExternalLink, Globe, KeyRound, Layers, RefreshCw, Server, Shield } from 'lucide-react'
import { WikiInfoButton } from '@/components/ui'
import { priorityBoardHref } from '@/app/graph/deepLinks'
import type { InsightsSummary } from '@/lib/insights/types'
import { ago, Select, type SelectOption } from '../ui/primitives'
import { cx } from '../ui/cx'

export type ProjectMode = 'domain' | 'batch' | 'ip'

export const MODE_LABEL: Record<ProjectMode, string> = { domain: 'Single domain', batch: 'Domain batch', ip: 'IP targets' }
export const MODE_ICON = { domain: Globe, batch: Boxes, ip: Server } as const

export function modeOf(p: { ipMode?: boolean | null; domainBatchMode?: boolean | null }): ProjectMode {
  return p.ipMode ? 'ip' : p.domainBatchMode ? 'batch' : 'domain'
}

/** The run chip: the latest published run, its score model and how it ended (plan §3 states). */
export function RunChip({ s }: { s: InsightsSummary | undefined }) {
  if (!s) return null
  if (s.liveRun) {
    return <span className={cx('ins-run', 'live')}><span className={cx('dot')} />Triage running · {s.liveRun.phase ?? s.liveRun.status}</span>
  }
  if (s.triaged === null) return <span className={cx('ins-run', 'none')}><span className={cx('dot')} />Triage state unknown</span>
  if (!s.triaged) return <span className={cx('ins-run', 'none')}><span className={cx('dot')} />No triage run yet</span>
  const r = s.run
  // Triaged rows without a TriageRun row: an imported project, or runs trimmed by retention.
  if (!r) return <span className={cx('ins-run')}><span className={cx('dot')} />Triaged · run record not kept</span>
  const partial = r.status === 'completed_partial'
  return (
    <span className={cx('ins-run', partial && 'partial')} title={`Triage run ${r.id} · ${r.status}`}>
      <span className={cx('dot')} />Triage run · {ago(r.finishedAt ?? r.startedAt)}{partial ? ' · partial' : ''}
      {r.scoreModelVersion ? ` · score model ${r.scoreModelVersion}` : ''}
    </span>
  )
}

const LEVEL: Record<'owner' | 'write' | 'read', string> = { owner: 'Owner', write: 'Editor', read: 'Viewer' }

export function InsightsHeader({ projectId, name, mode, target, summary, projects, onProject, onPortfolio, onRefresh }: {
  projectId: string; name: string; mode: ProjectMode; target: string; summary: InsightsSummary | undefined
  projects: SelectOption[]; onProject: (id: string) => void; onPortfolio: () => void; onRefresh: () => void
}) {
  const ModeIcon = MODE_ICON[mode]
  const access = summary?.access
  return (
    <>
      <div className={cx('ins-titlebar')}>
        <h1 className={cx('ins-title')}>Insights</h1>
        <WikiInfoButton target="insights" title="Insights in the wiki" />
        <span className={cx('ins-crumb')}>
          <ModeIcon size={14} aria-label={MODE_LABEL[mode]} />
          <span>{name}</span>
          {target && <><span className={cx('sep')}>/</span><span className={cx('crumb-target')}>{target}</span></>}
        </span>
        <span className={cx('grow')} />
        <RunChip s={summary} />
        <button type="button" className={cx('icon-btn')} title="Read every Insights block again" aria-label="Refresh Insights" onClick={onRefresh}>
          <RefreshCw size={14} />
        </button>
      </div>
      <div className={cx('ins-scopebar')}>
        <Select label="Project" value={projectId} width={300} onChange={onProject} options={projects} />
        <button type="button" className={cx('btn')} onClick={onPortfolio}><Layers size={13} />View portfolio</button>
        {access && (
          <span className={cx('access-chip')} title={access.raw
            ? 'Your access reaches raw data (R*): agent step content is shown.'
            : 'Below raw-data access (R*): agent step content is not sent to this page.'}>
            <KeyRound size={12} />{LEVEL[access.level] ?? access.level}{access.raw ? '' : ' · raw data hidden'}
          </span>
        )}
        <span className={cx('grow')} style={{ flex: 1 }} />
        <Link className={cx('btn')} href={priorityBoardHref(projectId)}><ExternalLink size={13} />Open Priority Board</Link>
        <Link className={cx('btn')} href="/reports"><Shield size={13} />Open Reports</Link>
      </div>
      <div className={cx('ins-tagline')}><p>What is proven. What needs validation. Where to investigate next.</p></div>
    </>
  )
}
