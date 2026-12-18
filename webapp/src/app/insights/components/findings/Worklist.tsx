'use client'

import { useMemo } from 'react'
import Link from 'next/link'
import { ChevronLeft, ChevronRight, ExternalLink, Search, Wrench, X } from 'lucide-react'
import { priorityBoardHref } from '@/app/graph/deepLinks'
import type { InsightsSummary } from '@/lib/insights/types'
import {
  DISPOSITION_TITLE, DISPOSITIONS, FINDING_LABELS, FOUND_BY, FOUND_BY_LABEL, LABEL_SHORT, TIER_NAME, TIERS, foundByOf, sourceLabel,
} from '@/lib/insights/vocab'
import { Card, LabelTag, Segmented, Select, TierChip, activate, fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { urlText, type InsightsState, type StatePatch } from '../../insightsUrl'
import { useUrlTextDraft } from '../../hooks/useUrlTextDraft'
import { WorkTable } from './WorkTable'
import { filterRows, fixGroups, worklistRows, type WorkRow } from './rows'

export const PAGE = 25
/**
 * The board's row cap (`_TRIAGE_LIST_MAX`, agentic/api.py): past it, `total` is exact and the rows
 * are the first ones in board order plus the rows a person decided (`readBoardRows`).
 */
export const BOARD_ROW_CAP = 2000

export function Worklist({ projectId, rows, boardTotal, showLeadsToggle, s, state, set, onOpen, proofKinds }: {
  projectId: string; rows: WorkRow[]; boardTotal: number; showLeadsToggle: boolean; s: InsightsSummary
  state: InsightsState; set: (p: StatePatch, o?: { replace?: boolean }) => void; onOpen: (r: WorkRow) => void
  proofKinds?: Map<string, string>
}) {
  const all = useMemo(() => worklistRows(rows, state.leads), [rows, state.leads])
  const filtered = useMemo(() => filterRows(all, state), [all, state])
  const sectionCounts = useMemo(() => {
    const m = new Map<number, number>()
    for (const r of filtered) m.set(r.section, (m.get(r.section) ?? 0) + 1)
    return m
  }, [filtered])
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE))
  const page = Math.min(state.page, pages)
  const shown = filtered.slice((page - 1) * PAGE, page * PAGE)
  const sources = [...new Set(all.map(r => r.f.source).filter(Boolean))].sort()
  const leadCount = rows.filter(r => r.lead && !r.stale).length
  const f = (patch: StatePatch) => set({ ...patch, page: null }, { replace: true })
  const [q, setQ] = useUrlTextDraft(state.q ?? '', v => f({ q: v || null }), urlText)
  const chips = (['host', 'blocker'] as const).filter(k => state[k])
  const count = (pred: (r: WorkRow) => boolean) => all.filter(pred).length
  return (
    <Card id="insights-worklist" title="Finding worklist" flush
      sub="Every Priority Board row across the eight finding types: the board's own order, disposition and layers. Insights reads; verdicts are made on the board."
      actions={<>
        <Segmented label="Worklist mode" value={state.mode ?? 'list'} onChange={m => set({ mode: m === 'groups' ? 'groups' : null, page: null })}
          options={[{ value: 'list', label: 'Findings' }, { value: 'groups', label: 'Group by fix' }]} />
        <Link className={cx('btn')} href={priorityBoardHref(projectId, { disposition: state.disp, tier: state.tier, q: state.q })}>
          <ExternalLink size={13} />Priority Board
        </Link>
      </>}>
      <div style={{ display: 'flex', gap: 8, padding: '12px 16px', borderBottom: '1px solid var(--border-default)', flexWrap: 'wrap', alignItems: 'center' }}>
        <label className={cx('search')}>
          <Search size={13} />
          <input aria-label="Search findings" placeholder="Search findings, hosts, detectors or node IDs…" value={q}
            onChange={e => setQ(e.target.value)} />
        </label>
        <Select label="Disposition" value={state.disp ?? ''} onChange={v => f({ disp: (v || null) as InsightsState['disp'] })}
          options={[{ value: '', label: 'Any', meta: all.length }, ...DISPOSITIONS.map(d => ({ value: d, label: DISPOSITION_TITLE[d], meta: count(r => r.disposition === d) }))]} />
        <Select label="Tier" value={state.tier ?? ''} onChange={v => f({ tier: (v || null) as InsightsState['tier'] })}
          options={[{ value: '', label: 'Any' }, ...TIERS.map(t => ({ value: t, label: `${t} · ${TIER_NAME[t]}`, meta: count(r => r.section === 0 && r.tier === t) }))]} />
        <Select label="Type" value={state.label ?? ''} onChange={v => f({ label: v || null })}
          options={[{ value: '', label: 'All eight' }, ...FINDING_LABELS.map(l => ({ value: l, label: LABEL_SHORT[l] ?? l, meta: count(r => r.f.label === l) }))]} />
        <Select label="Found by" value={state.found ?? ''} onChange={v => f({ found: (v || null) as InsightsState['found'] })}
          options={[{ value: '', label: 'Anyone' }, ...FOUND_BY.map(b => ({ value: b, label: FOUND_BY_LABEL[b], meta: count(r => foundByOf(r.f.source) === b) }))]} />
        <Select label="Source" value={state.source ?? ''} onChange={v => f({ source: v || null })}
          options={[{ value: '', label: 'Any' }, ...sources.map(src => ({ value: src, label: sourceLabel(src), meta: count(r => r.f.source === src) }))]} />
        <Select label="Decided by" value={state.decided ?? ''} onChange={v => f({ decided: (v || null) as InsightsState['decided'] })}
          options={[{ value: '', label: 'Anyone' }, { value: 'rules', label: 'Rules only' }, { value: 'review', label: 'A review' }, { value: 'person', label: 'A person' }]} />
        {chips.map(k => (
          <button key={k} type="button" className={cx('chip', 'infoc')} style={{ cursor: 'pointer' }} onClick={() => f({ [k]: null })}
            aria-label={`Remove the ${k} filter`}>
            {k === 'host' ? 'Host' : 'Blocker'}: {state[k]} <X size={11} />
          </button>
        ))}
        {showLeadsToggle && leadCount > 0 && (
          <label className={cx('link')} style={{ marginLeft: 'auto', gap: 6 }}>
            <input type="checkbox" checked={state.leads} onChange={e => f({ leads: e.target.checked })} />
            Show {fmt(leadCount)} leads for the agent (not counted)
          </label>
        )}
      </div>
      {state.mode === 'groups' ? <FixGroups rows={rows} onOpen={onOpen} /> : (
        <>
          <WorkTable rows={shown} onOpen={onOpen} proofKinds={proofKinds} sectionHeads sectionCounts={sectionCounts}
            empty={<div className={cx('empty')}><b>No finding matches</b>Filters apply to the rows the board returned.</div>} />
          <div className={cx('card-f')}>
            <span>
              {fmt(filtered.length)} of {fmt(all.length)} rows shown · board total {fmt(boardTotal)} = {fmt(s.total)} counted
              {' + '}{fmt(s.leadsPending)} leads for the agent + {fmt(s.stale)} no longer reported · board order (section, score, severity, id)
              {boardTotal > rows.length
                ? ` · the board loaded ${fmt(rows.length)} of ${fmt(boardTotal)} rows: its first ${fmt(Math.min(rows.length, BOARD_ROW_CAP))}, then ${fmt(Math.max(0, rows.length - BOARD_ROW_CAP))} more that a person decided`
                : ''}
            </span>
            <span className={cx('grow')} />
            <span className={cx('pager')}>
              <button type="button" className={cx('icon-btn')} disabled={page <= 1} aria-label="Previous page" onClick={() => set({ page: page - 1 }, { replace: true })}><ChevronLeft size={14} /></button>
              <span className={cx('num')}>Page {page} of {pages}</span>
              <button type="button" className={cx('icon-btn')} disabled={page >= pages} aria-label="Next page" onClick={() => set({ page: page + 1 }, { replace: true })}><ChevronRight size={14} /></button>
            </span>
          </div>
        </>
      )}
    </Card>
  )
}

export function FixGroups({ rows, onOpen }: { rows: WorkRow[]; onOpen: (r: WorkRow) => void }) {
  const groups = fixGroups(rows)
  if (!groups.length) {
    return <div className={cx('empty')}><Wrench size={22} /><b>No fix groups yet</b>A triage run groups findings by the one fix that closes them.</div>
  }
  return (
    <>
      <div className={cx('tbl-wrap')}>
        <table className={cx('tbl')}>
          <thead>
            <tr>
              <th scope="col">Fix (triage_fix_lever)</th><th scope="col">Best score · tier</th><th scope="col" className={cx('r')}>Findings</th>
              <th scope="col" className={cx('r')}>Reportable</th><th scope="col" className={cx('r')}>Hosts</th><th scope="col">Types</th>
            </tr>
          </thead>
          <tbody>
            {groups.map(g => (
              <tr key={g.key} className={cx('click')} tabIndex={0} onClick={() => onOpen(g.best)} onKeyDown={activate(() => onOpen(g.best))}
                aria-label={`${g.fix ?? g.key}: open the most urgent finding`}>
                <td>
                  <div className={cx('t1')} style={{ display: 'flex', gap: 8, alignItems: 'center' }}><Wrench size={13} />{g.fix ?? 'No fix text (rules-only run)'}</div>
                  <div className={cx('t2')}>{g.key}</div>
                </td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {g.best.score !== null && <span className={cx('score')}>{g.best.score.toFixed(1)}</span>}
                  {g.best.tier && <TierChip tier={g.best.tier} sm />}
                </td>
                <td className={cx('r', 'num')}>{g.rows.length}</td>
                <td className={cx('r', 'num')}>{g.reportable || <span className={cx('faint')}>0</span>}</td>
                <td className={cx('r', 'num')}>{g.hosts.length}</td>
                <td><span style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 12px' }}>{[...new Set(g.rows.map(x => x.f.label))].map(l => <LabelTag key={l} label={l} />)}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className={cx('card-f')}><span>{groups.length} fixes close {groups.reduce((n, g) => n + g.rows.length, 0)} open findings · one problem, one fix (triage_group_key)</span></div>
    </>
  )
}
