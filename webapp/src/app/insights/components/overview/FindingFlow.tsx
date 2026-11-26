'use client'

import { useState } from 'react'
import { ArrowRight, Waypoints } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { FlowRow } from '@/lib/insights/types'
import {
  DISPOSITION_TITLE, DISPOSITIONS, FLOW_TARGETS, LABEL_SHORT, NOT_COUNTED, NOT_COUNTED_LABEL,
  type Disposition, type FlowTarget,
} from '@/lib/insights/vocab'
import { Card, Legend, Segmented, dispColor, fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { FlowChart, TableTwin } from '../charts/ChartKit'
import type { FlowLink, FlowNode } from '../charts/flowLayout'

const MEANING: Record<FlowTarget, string> = {
  reportable: 'Proven, or confirmed by a person.',
  candidate: 'Might be real: verify it before reporting it.',
  info: 'No impact, even if real.',
  excluded: 'A person called it a false positive, or it was resolved.',
  muted: 'Hidden by a person, an agent or a Mute Rule. Only the report\'s "Suppressed" lines count it; Muted Nodes lists it.',
  stale: 'A later scan of its source no longer reports it. The Priority Board still lists it.',
  leads: 'Waiting for the agent to confirm it. The Priority Board lists it; it is counted once confirmed.',
}
const isDisp = (k: string): k is Disposition => (DISPOSITIONS as readonly string[]).includes(k)
const nameOf = (k: FlowTarget) => (isDisp(k) ? DISPOSITION_TITLE[k] : NOT_COUNTED_LABEL[k])
const plural = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'finding' : 'findings'}`

export interface FlowDrill {
  /** The worklist filtered to a type and/or disposition; `leads` turns agent leads on. */
  open: (filters: { label?: string | null; disp?: Disposition | null; leads?: boolean }) => void
}

/** Every finding once, from its type to its disposition, with the ones the counts leave out. */
export function FindingFlow({ flow, total, c, drill }: { flow: FlowRow[] | null; total: number | null; c: ChartColors; drill: FlowDrill }) {
  const [mode, setMode] = useState<'chart' | 'table'>('chart')
  const rows = flow ?? []
  const totals = Object.fromEntries(FLOW_TARGETS.map(k => [k, rows.reduce((n, r) => n + r[k], 0)])) as Record<FlowTarget, number>
  const all = rows.reduce((n, r) => n + r.total, 0)
  const notCounted = NOT_COUNTED.reduce((n, k) => n + totals[k], 0)
  const color = (k: string) => (isDisp(k) ? dispColor(c, k) : c['chart-rest'])
  const linkDrill = (l: FlowLink) => (isDisp(l.target) ? () => drill.open({ label: l.source, disp: l.target as Disposition })
    : l.target === 'leads' ? () => drill.open({ label: l.source, leads: true }) : null)
  const nodeDrill = (n: FlowNode, side: 'source' | 'target') => (side === 'source' ? () => drill.open({ label: n.key })
    : isDisp(n.key) ? () => drill.open({ disp: n.key as Disposition })
      : n.key === 'leads' ? () => drill.open({ leads: true }) : null)
  const describeLink = (l: FlowLink) => {
    const typeTotal = rows.find(r => r.label === l.source)?.total || 1
    const go = linkDrill(l)
    return (<>
      <div className={cx('tt-h')}>{LABEL_SHORT[l.source] ?? l.source} → {nameOf(l.target as FlowTarget)}</div>
      <div className={cx('tt-row')}>
        <i style={{ '--c': color(l.target) } as React.CSSProperties} /><b>{l.value.toLocaleString()}</b>
        <span>{l.value === 1 ? 'finding' : 'findings'} · {Math.round((l.value / typeTotal) * 100)}% of this type</span>
      </div>
      <div className={cx('tt-note')}>
        {MEANING[l.target as FlowTarget]}{!go ? '' : l.target === 'leads' ? ' Click to show them in the worklist.' : ' Click to open them.'}
      </div>
    </>)
  }
  const describeNode = (n: FlowNode, side: 'source' | 'target') => {
    const parts = side === 'source'
      ? FLOW_TARGETS.map(k => ({ k, v: rows.find(r => r.label === n.key)?.[k] ?? 0, name: nameOf(k), col: color(k) }))
      : rows.map(r => ({ k: r.label, v: r[n.key as FlowTarget], name: LABEL_SHORT[r.label] ?? r.label, col: color(n.key) }))
          .sort((a, b) => b.v - a.v)
    return (<>
      <div className={cx('tt-h')}>{n.name} · {plural(n.value)}</div>
      {parts.filter(p => p.v > 0).map(p => (
        <div className={cx('tt-row')} key={p.k}><i style={{ '--c': p.col } as React.CSSProperties} /><b>{p.v.toLocaleString()}</b><span>{p.name}</span></div>
      ))}
      {side === 'target' && <div className={cx('tt-note')}>{MEANING[n.key as FlowTarget]}</div>}
    </>)
  }
  const table = {
    cols: ['Finding type', ...FLOW_TARGETS.map(nameOf), 'Total'],
    rows: [...rows.map(r => [LABEL_SHORT[r.label] ?? r.label, ...FLOW_TARGETS.map(k => r[k]), r.total]),
      ['All types', ...FLOW_TARGETS.map(k => totals[k]), all]],
    onRow: (i: number) => (i < rows.length ? drill.open({ label: rows[i].label }) : drill.open({})),
    maxHeight: 360,
  }
  const present = FLOW_TARGETS.filter(k => totals[k] > 0)
  const leftOut = NOT_COUNTED.filter(k => totals[k] > 0).map(k => `${fmt(totals[k])} ${nameOf(k).toLowerCase()}`).join(' · ')
  return (
    <Card icon={Waypoints} title="Every finding, from where it was found to what was decided" flush
      sub="Each finding once: its type on the left, its disposition on the right. The findings the counts leave out are on the right too, so every number on this page adds up."
      actions={<Segmented label="Every finding: view as" value={mode} onChange={setMode}
        options={[{ value: 'chart', label: 'Chart' }, { value: 'table', label: 'Table' }]} />}
      foot={<>
        <span>{flow ? `${fmt(all)} findings = ${fmt(total)} counted + ${fmt(notCounted)} not counted${leftOut ? ` (${leftOut})` : ''}` : 'The flow could not be read.'}</span>
        <span className={cx('grow')} />
        <button type="button" className={cx('link')} onClick={() => drill.open({})}>Findings <ArrowRight size={12} /></button>
      </>}>
      <div style={{ padding: '12px 16px 10px' }}>
        {flow === null ? <div className={cx('empty')}>The flow could not be read.</div>
          : !all ? <div className={cx('empty')}>No finding in this project yet.</div>
            : mode === 'table' ? <TableTwin {...table} caption="Every finding by type and disposition" />
              : (<>
                <div style={{ marginBottom: 10 }}>
                  <Legend items={[
                    ...DISPOSITIONS.filter(d => totals[d] > 0).map(d => ({ label: DISPOSITION_TITLE[d], color: color(d) })),
                    ...(notCounted ? [{ label: 'Not counted', color: c['chart-rest'] }] : []),
                  ]} />
                </div>
                <FlowChart
                  sources={rows.map(r => ({ key: r.label, value: r.total, name: LABEL_SHORT[r.label] ?? r.label }))}
                  targets={present.map(k => ({ key: k, value: totals[k], name: nameOf(k), group: isDisp(k) ? 'counted' : 'not counted' }))}
                  links={rows.flatMap(r => FLOW_TARGETS.map(k => ({ source: r.label, target: k, value: r[k] })))}
                  colorOf={color} sourceColor={c['text-tertiary']} groupLabel={{ 'not counted': 'Not counted' }}
                  drill={{ link: linkDrill, node: nodeDrill }} describeLink={describeLink} describeNode={describeNode}
                  ariaLabel={`${all} findings by type and disposition: ${present.map(k => `${nameOf(k)} ${totals[k]}`).join(', ')}. The Table view lists every number.`} />
              </>)}
      </div>
    </Card>
  )
}
