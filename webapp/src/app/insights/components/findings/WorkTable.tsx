'use client'

import { Fragment, type ReactNode } from 'react'
import { ArrowUpRight } from 'lucide-react'
import { SECTION_NAMES, sourceLabel } from '@/lib/insights/vocab'
import { DispChip, LabelTag, Signals, TierChip, activate } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { dispositionLine, type WorkRow } from './rows'

export function WorkRowView({ r, onOpen, proofKind, showDisp = true }: {
  r: WorkRow; onOpen: (r: WorkRow) => void; proofKind?: string | null; showDisp?: boolean
}) {
  const f = r.f
  const open = () => onOpen(r)
  return (
    <tr className={cx('click')} tabIndex={0} onClick={open} onKeyDown={activate(open)} aria-label={`${f.name || f.id}: open evidence`}
      data-finding={f.id}>
      <td style={{ maxWidth: 420 }}>
        <div className={cx('t1')}>{f.name || f.id}{r.lead && <span className={cx('chip', 'infoc', 'sm', 'lead-chip')}>Lead for the agent · not counted</span>}</div>
        <div className={cx('t2')}>{f.location || f.host || ''}</div>
      </td>
      <td style={{ whiteSpace: 'nowrap' }}>
        {r.section === 1 ? <span className={cx('faint')}>not ranked</span>
          : r.section >= 2 ? <span className={cx('faint')}>{r.section === 3 ? 'resolved' : 'false positive'}</span>
            : <>{r.score !== null && <span className={cx('score')}>{r.score.toFixed(1)}</span>}{r.tier && <TierChip tier={r.tier} sm />}</>}
      </td>
      {showDisp && (
        <td style={{ whiteSpace: 'nowrap' }}>
          <DispChip d={r.disposition} />
          <span className={cx('sub')}>{dispositionLine(r, proofKind)}</span>
        </td>
      )}
      <td><LabelTag label={f.label} /><span className={cx('sub')}>{sourceLabel(f.source)}</span></td>
      <td><Signals list={f.triage_signals} max={2} /></td>
      <td className={cx('r')}>
        <button type="button" className={cx('open-btn')} tabIndex={-1} aria-hidden="true"
          onClick={e => { e.stopPropagation(); open() }}><ArrowUpRight size={13} /></button>
      </td>
    </tr>
  )
}

export function WorkTable({ rows, onOpen, proofKinds, sectionHeads = false, sectionCounts, empty }: {
  rows: WorkRow[]; onOpen: (r: WorkRow) => void; proofKinds?: Map<string, string>; sectionHeads?: boolean
  /** Rows per section across every page; the page's own rows when absent. */
  sectionCounts?: Map<number, number>
  empty?: ReactNode
}) {
  const counts = sectionCounts ?? new Map<number, number>()
  if (!sectionCounts) for (const r of rows) counts.set(r.section, (counts.get(r.section) ?? 0) + 1)
  const heads = rows.map((r, i) => sectionHeads && (i === 0 || rows[i - 1].section !== r.section))
  return (
    <div className={cx('tbl-wrap')}>
      <table className={cx('tbl')}>
        <thead>
          <tr>
            <th scope="col">Finding / affected asset</th><th scope="col">Score · tier</th><th scope="col">Disposition</th>
            <th scope="col">Type</th><th scope="col">Signals</th><th aria-label="Open" />
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const head = heads[i]
            return (
              <Fragment key={r.key}>
                {head && (
                  <tr className={cx('section-row')}><td colSpan={6}>{SECTION_NAMES[r.section] ?? 'Other'} · {counts.get(r.section)}</td></tr>
                )}
                <WorkRowView r={r} onOpen={onOpen} proofKind={proofKinds?.get(r.f.id)} />
              </Fragment>
            )
          })}
          {!rows.length && empty && <tr><td colSpan={6}>{empty}</td></tr>}
        </tbody>
      </table>
    </div>
  )
}
