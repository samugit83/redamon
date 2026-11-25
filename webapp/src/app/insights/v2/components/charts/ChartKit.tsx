'use client'

/**
 * Insights' charts. Every card asks a question, says what it reads, and has a
 * Table view so no value is tooltip-only; a chart that drills passes
 * `table.onRow` too, which is the keyboard path to the same drill. Colour comes
 * from the validated --chart-* tokens only (useChartColors).
 */
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ScatterChart, Scatter, ZAxis,
  Cell, ReferenceLine, LabelList,
} from 'recharts'
import { Database, Workflow, Bot, Radar } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import { Segmented, Legend, activate } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { layoutFlow, type FlowLink, type FlowNode, type FlowNodeIn, type FlowLinkIn } from './flowLayout'

const SOURCE_ICON = { 'Priority Board': Workflow, Graph: Database, Agent: Bot, Recon: Radar } as const
export type ChartSource = keyof typeof SOURCE_ICON

export interface TableTwinProps {
  cols: string[]
  rows: ReactNode[][]
  onRow?: (i: number) => void
  maxHeight?: number
  caption?: string
}

export function TableTwin({ cols, rows, onRow, maxHeight = 280, caption }: TableTwinProps) {
  return (
    <div style={{ maxHeight, overflow: 'auto' }}>
      <table className={cx('mini-tbl')}>
        {caption && <caption className={cx('sr-only')}>{caption}</caption>}
        <thead><tr>{cols.map((c, i) => <th key={c} scope="col" className={cx(i > 0 && 'r')}>{c}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className={cx(onRow && 'click')} tabIndex={onRow ? 0 : undefined}
              onClick={onRow ? () => onRow(i) : undefined} onKeyDown={onRow ? activate(() => onRow(i)) : undefined}>
              {r.map((v, j) => <td key={j} className={cx(j > 0 && 'r')}>{typeof v === 'number' ? v.toLocaleString() : v}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function ChartCard({ q, sub, source = 'Graph', span = 6, table, legend, children, foot, height, id }: {
  q: string; sub?: ReactNode; source?: ChartSource; span?: number; table?: TableTwinProps
  legend?: { label: string; color: string }[]; children: ReactNode; foot?: ReactNode; height?: number; id?: string
}) {
  const [mode, setMode] = useState<'chart' | 'table'>('chart')
  const Icon = SOURCE_ICON[source] ?? Database
  return (
    <section className={cx('card', 'chart-card', `span-${span}`)} id={id} aria-label={q}>
      <header className={cx('card-h')}>
        <div style={{ minWidth: 0 }}>
          <h3 className={cx('chart-q')}>{q}</h3>
          {sub && <div className={cx('card-s')}>{sub}</div>}
        </div>
        {table && (
          <div className={cx('actions')}>
            <Segmented label={`${q}: view as`} value={mode} onChange={setMode}
              options={[{ value: 'chart', label: 'Chart' }, { value: 'table', label: 'Table' }]} />
          </div>
        )}
      </header>
      <div className={cx('chart-body')} style={height && mode === 'chart' ? { minHeight: height } : undefined}>
        {mode === 'chart' || !table
          ? (<>{legend && legend.length > 0 && <div style={{ marginBottom: 10 }}><Legend items={legend} /></div>}{children}</>)
          : <TableTwin {...table} caption={q} />}
      </div>
      <footer className={cx('chart-foot')}>
        <span className={cx('src')}><Icon size={12} />{source}</span><span className={cx('grow')} />{foot}
      </footer>
    </section>
  )
}

interface TTPayload { value?: number; name?: string; dataKey?: string; color?: string; fill?: string; payload?: Record<string, unknown> }

export function TT({ active, payload, label, fmt }: {
  active?: boolean; payload?: TTPayload[]; label?: ReactNode; fmt?: (v: number) => string
}) {
  if (!active || !payload?.length) return null
  const rows = payload.filter(p => p.value !== 0 && p.value != null)
  return (
    <div className={cx('tt')}>
      <div className={cx('tt-h')}>{label}</div>
      {rows.map(p => (
        <div className={cx('tt-row')} key={String(p.dataKey ?? p.name)}>
          <i style={{ '--c': p.color || (p.payload?.fill as string) || p.fill } as CSSProperties} />
          <b>{fmt ? fmt(p.value as number) : (p.value as number).toLocaleString()}</b><span>{p.name}</span>
        </div>
      ))}
    </div>
  )
}

function axis(c: ChartColors) {
  return { tick: { fill: c['text-tertiary'], fontSize: 11 }, axisLine: false, tickLine: false }
}

export interface Series { key: string; label: string; color: string }

type Row = Record<string, unknown>
/** Chart rows are plain records; an interface row is read through this view. */
type Rows = ReadonlyArray<object>
const payloadOf = (e: unknown): Row => ((e as { payload?: Row })?.payload ?? (e as Row))

/** Horizontal stacked bars: one row per category, segments apart by a 2px surface gap. */
export function HStack({ c, data, cat, series, height, catWidth = 120, onClick, barSize = 14 }: {
  c: ChartColors; data: Rows; cat: string; series: Series[]; height?: number; catWidth?: number
  onClick?: (row: Row, seriesKey: string) => void; barSize?: number
}) {
  const h = height ?? Math.max(120, data.length * (barSize + 14) + 28)
  return (
    <ResponsiveContainer width="100%" height={h}>
      <BarChart data={data as Row[]} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 0 }} barCategoryGap={8}>
        <CartesianGrid horizontal={false} stroke={c['border-subtle']} />
        <XAxis type="number" {...axis(c)} allowDecimals={false} />
        <YAxis type="category" dataKey={cat} width={catWidth} {...axis(c)} tick={{ fill: c['text-secondary'], fontSize: 11.5 }} />
        <Tooltip cursor={{ fill: c['bg-tertiary'], opacity: 0.6 }} content={<TT />} />
        {series.map((s, i) => (
          <Bar key={s.key} dataKey={s.key} name={s.label} stackId="a" fill={s.color} barSize={barSize}
            stroke={c['bg-secondary']} strokeWidth={2} radius={i === series.length - 1 ? [0, 4, 4, 0] : 0}
            onClick={onClick ? (e: unknown) => onClick(payloadOf(e), s.key) : undefined}
            style={{ cursor: onClick ? 'pointer' : 'default' }} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

/** Vertical stacked columns; the stack total sits on the cap so a short column stays readable. */
export function VStack({ c, data, cat, series, height = 220, barSize = 22, tickFmt, totals, onClick }: {
  c: ChartColors; data: Rows; cat: string; series: Series[]; height?: number; barSize?: number
  tickFmt?: (v: string) => string; totals?: boolean; onClick?: (row: Row, seriesKey: string) => void
}) {
  const rows = data as Row[]
  const total = (i: number) => series.reduce((n, s) => n + (Number(rows[i]?.[s.key]) || 0), 0)
  const capLabel = (props: { x?: number | string; y?: number | string; width?: number | string; index?: number }) => (
    <text x={Number(props.x) + Number(props.width) / 2} y={Number(props.y) - 6} textAnchor="middle" fill={c['text-secondary']} fontSize={11} fontWeight={600}>
      {total(props.index ?? 0).toLocaleString()}
    </text>
  )
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={rows} margin={{ top: totals ? 18 : 6, right: 8, bottom: 0, left: -18 }} barCategoryGap="28%">
        <CartesianGrid vertical={false} stroke={c['border-subtle']} />
        <XAxis dataKey={cat} {...axis(c)} tick={{ fill: c['text-secondary'], fontSize: 11 }} tickFormatter={tickFmt} interval="preserveStartEnd" />
        <YAxis {...axis(c)} allowDecimals={false} />
        <Tooltip cursor={{ fill: c['bg-tertiary'], opacity: 0.6 }} content={<TT />} />
        {series.map((s, i) => (
          <Bar key={s.key} dataKey={s.key} name={s.label} stackId="a" fill={s.color} barSize={barSize}
            stroke={c['bg-secondary']} strokeWidth={2} radius={i === series.length - 1 ? [4, 4, 0, 0] : 0} isAnimationActive={false}
            onClick={onClick ? (e: unknown) => onClick(payloadOf(e), s.key) : undefined} style={{ cursor: onClick ? 'pointer' : 'default' }}>
            {totals && i === series.length - 1 && <LabelList dataKey={s.key} content={capLabel} />}
          </Bar>
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

/** Single-series horizontal bars with the value at the tip. */
export function HBars({ c, data, cat, val, color, colorOf, height, catWidth = 150, barSize = 12, fmt, name = 'Count', onClick }: {
  c: ChartColors; data: Rows; cat: string; val: string; color?: string; colorOf?: (r: Row) => string
  height?: number; catWidth?: number; barSize?: number; fmt?: (v: number) => string; name?: string; onClick?: (row: Row) => void
}) {
  const h = height ?? Math.max(110, data.length * (barSize + 14) + 20)
  return (
    <ResponsiveContainer width="100%" height={h}>
      <BarChart data={data as Row[]} layout="vertical" margin={{ top: 0, right: 40, bottom: 0, left: 0 }} barCategoryGap={8}>
        <XAxis type="number" hide />
        <YAxis type="category" dataKey={cat} width={catWidth} {...axis(c)} tick={{ fill: c['text-secondary'], fontSize: 11.5 }} />
        <Tooltip cursor={{ fill: c['bg-tertiary'], opacity: 0.6 }} content={<TT fmt={fmt} />} />
        <Bar dataKey={val} name={name} fill={color} barSize={barSize} radius={[0, 4, 4, 0]} isAnimationActive={false}
          onClick={onClick ? (e: unknown) => onClick(payloadOf(e)) : undefined} style={{ cursor: onClick ? 'pointer' : 'default' }}
          label={{ position: 'right', fill: c['text-secondary'], fontSize: 11, formatter: (v: unknown) => (fmt ? fmt(Number(v)) : Number(v).toLocaleString()) }}>
          {colorOf && (data as Row[]).map((d, i) => <Cell key={i} fill={colorOf(d)} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

/** A scatter, one Scatter per colour group so the legend names each. */
export function Dots({ c, data, x, y, z, xLabel, yLabel, xDomain, yDomain, groupOf, groups, height = 260, title, refX, refY, yFmt, onClick }: {
  c: ChartColors; data: Rows; x: string; y: string; z?: string; xLabel: string; yLabel: string
  xDomain: [number, number]; yDomain: [number, number]; groupOf: (r: Row) => string; groups: Series[]
  height?: number; title: (r: Row) => ReactNode; refX?: number; refY?: number; yFmt?: (v: number) => string; onClick?: (r: Row) => void
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <ScatterChart margin={{ top: 8, right: 16, bottom: 18, left: -8 }}>
        <CartesianGrid stroke={c['border-subtle']} />
        <XAxis type="number" dataKey={x} domain={xDomain} {...axis(c)}
          label={{ value: xLabel, position: 'insideBottom', offset: -10, fill: c['text-tertiary'], fontSize: 11 }} />
        <YAxis type="number" dataKey={y} domain={yDomain} {...axis(c)} tickFormatter={yFmt}
          label={{ value: yLabel, angle: -90, position: 'insideLeft', offset: 18, fill: c['text-tertiary'], fontSize: 11 }} />
        {z && <ZAxis type="number" dataKey={z} range={[36, 220]} />}
        {refX != null && <ReferenceLine x={refX} stroke={c['border-default']} />}
        {refY != null && <ReferenceLine y={refY} stroke={c['border-default']} />}
        <Tooltip cursor={{ stroke: c['border-default'] }} content={(p: unknown) => {
          const t = p as { active?: boolean; payload?: TTPayload[] }
          return t.active && t.payload?.length ? <div className={cx('tt')}>{title(t.payload[0].payload ?? {})}</div> : null
        }} />
        {groups.map(g => (
          <Scatter key={g.key} name={g.label} data={(data as Row[]).filter(d => groupOf(d) === g.key)} fill={g.color}
            stroke={c['bg-secondary']} strokeWidth={2} isAnimationActive={false}
            onClick={onClick ? (e: unknown) => onClick(payloadOf(e)) : undefined} style={{ cursor: onClick ? 'pointer' : 'default' }} />
        ))}
      </ScatterChart>
    </ResponsiveContainer>
  )
}

/**
 * A two-column flow (layoutFlow): sources left, targets right, each band as
 * thick as its count at both ends and coloured by its target. Hovering a band
 * or a node fades the rest and shows the numbers; a click drills when
 * `drill.link` / `drill.node` return a handler. The SVG takes no focus: the
 * card's Table view is the keyboard path, as for every chart here.
 */
export function FlowChart({ sources, targets, links, colorOf, sourceColor, height = 260, drill = {}, describeLink, describeNode, groupLabel = {}, ariaLabel }: {
  sources: FlowNodeIn[]; targets: FlowNodeIn[]; links: FlowLinkIn[]; colorOf: (key: string) => string; sourceColor: string
  height?: number; drill?: { link?: (l: FlowLink) => (() => void) | null; node?: (n: FlowNode, side: 'source' | 'target') => (() => void) | null }
  describeLink: (l: FlowLink) => ReactNode; describeNode: (n: FlowNode, side: 'source' | 'target') => ReactNode
  groupLabel?: Record<string, string>; ariaLabel: string
}) {
  const wrap = useRef<HTMLDivElement>(null)
  const [w, setW] = useState(960)
  const [hover, setHover] = useState<{ link?: FlowLink; node?: FlowNode; side?: 'source' | 'target' } | null>(null)
  const [tip, setTip] = useState<{ left: number; top: number; body: ReactNode } | null>(null)
  useEffect(() => {
    const el = wrap.current
    if (!el || typeof ResizeObserver === 'undefined') return undefined
    const ro = new ResizeObserver(([e]) => setW(Math.max(520, Math.round(e.contentRect.width))))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const LEFT = 170
  const RIGHT = 196
  const NODE = 8
  const x1 = w - RIGHT - NODE
  const L = layoutFlow({ sources, targets, links, height, x0: LEFT, x1, nodeW: NODE, gap: 4, minSlot: 16, groupGap: 22 })
  // A band thinner than its 1px separator would vanish: it is drawn as a line along its centre.
  const THIN = 1.5
  const xs = LEFT + NODE
  const xm = (xs + x1) / 2
  const centre = (l: FlowLink) => {
    const a = (l.sy0 + l.sy1) / 2
    const b = (l.ty0 + l.ty1) / 2
    return `M${xs},${a}C${xm},${a} ${xm},${b} ${x1},${b}`
  }
  const linkOn = (l: FlowLink) => !hover || (hover.link ? hover.link === l
    : hover.side === 'source' ? l.source === hover.node!.key : l.target === hover.node!.key)
  const nodeOn = (n: FlowNode, side: 'source' | 'target') => {
    if (!hover) return true
    if (hover.link) return (side === 'source' ? hover.link.source : hover.link.target) === n.key
    if (hover.side === side) return hover.node!.key === n.key
    return L.links.some(l => (side === 'source'
      ? l.source === n.key && l.target === hover.node!.key
      : l.target === n.key && l.source === hover.node!.key))
  }
  const show = (e: React.MouseEvent, h: NonNullable<typeof hover>, body: ReactNode) => {
    const r = wrap.current!.getBoundingClientRect()
    const x = e.clientX - r.left
    const y = e.clientY - r.top
    setHover(h)
    setTip({ left: x > w - 280 ? x - 268 : x + 14, top: Math.min(y + 12, height - 40), body })
  }
  const node = (n: FlowNode, side: 'source' | 'target') => {
    const go = drill.node?.(n, side) ?? null
    const textX = side === 'source' ? n.x - 10 : n.x + NODE + 10
    return (
      <g key={`${side}-${n.key}`} className={cx('flow-node', !nodeOn(n, side) && 'off', go && 'click')}
        data-flow-node={`${side}:${n.key}`}
        onMouseMove={e => show(e, { node: n, side }, describeNode(n, side))} onClick={go ?? undefined}>
        <rect x={n.x - (side === 'source' ? LEFT - 4 : 4)} y={n.slotTop} width={side === 'source' ? LEFT + NODE : RIGHT + NODE} height={n.slot} fill="transparent" />
        <rect x={n.x} y={n.y} width={NODE} height={Math.max(n.h, 1.5)} rx={2} fill={side === 'source' ? sourceColor : colorOf(n.key)} />
        <text x={textX} y={n.cy} dominantBaseline="central" textAnchor={side === 'source' ? 'end' : 'start'}>
          <tspan className={cx('nm')}>{n.name ?? n.key}</tspan><tspan className={cx('n')} dx={6}>{n.value.toLocaleString()}</tspan>
        </text>
      </g>
    )
  }
  return (
    <div className={cx('flow')} ref={wrap} onMouseLeave={() => { setHover(null); setTip(null) }}>
      <svg width={w} height={height} role="img" aria-label={ariaLabel}>
        {L.links.map(l => {
          const go = drill.link?.(l) ?? null
          const cls = cx('flow-link', hover && (linkOn(l) ? 'on' : 'off'), go && 'click')
          const on = { onMouseMove: (e: React.MouseEvent) => show(e, { link: l }, describeLink(l)), onClick: go ?? undefined }
          const key = `${l.source}>${l.target}`
          if (l.w >= THIN) return <path key={key} data-flow-link={key} d={l.path} fill={colorOf(l.target)} className={cls} {...on} />
          return (
            <g key={key} data-flow-link={key} {...on}>
              <path d={centre(l)} className={`${cls} ${cx('thin')}`} style={{ stroke: colorOf(l.target) }} />
              <path d={centre(l)} className={cx('flow-hit')} />
            </g>
          )
        })}
        {L.sources.map(n => node(n, 'source'))}
        {L.targets.map(n => node(n, 'target'))}
        {L.groups.map(g => (
          <text key={String(g.group)} className={cx('gh')} x={(L.targets[0]?.x ?? 0) + NODE + 10} y={g.y + 15}>
            {(groupLabel[String(g.group)] ?? String(g.group)).toUpperCase()}
          </text>
        ))}
      </svg>
      {tip && <div className={`${cx('tt')} ${cx('flow-tt')}`} style={{ left: tip.left, top: tip.top }}>{tip.body}</div>}
    </div>
  )
}
