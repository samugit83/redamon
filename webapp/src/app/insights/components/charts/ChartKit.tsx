'use client'

/**
 * Insights' charts. Every card asks a question, says what it reads, and has a
 * Table view so no value is tooltip-only; a chart that drills passes
 * `table.onRow` too, which is the keyboard path to the same drill. Colour comes
 * from the validated --chart-* tokens only (useChartColors).
 */
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import dynamic from 'next/dynamic'
import { Database, Workflow, Bot, Radar } from 'lucide-react'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'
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

export interface TTPayload { value?: number; name?: string; dataKey?: string; color?: string; fill?: string; payload?: Record<string, unknown> }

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

export interface Series { key: string; label: string; color: string }

// The Recharts charts are a chunk of their own (INS-3), fetched when a tab first draws one; the
// Overview draws only FlowChart. One loader for all of them, so they share one fetch.
const loadRecharts = () => import('./RechartsKit')
// next/dynamic needs its options as an object literal at each call (the build rejects a shared const).
const ChartLoading = () => <div className={cx('loading')}>Drawing the chart…</div>
const CHART = { label: 'this chart' }
/** Horizontal stacked bars: one row per category, segments apart by a 2px surface gap. */
export const HStack = dynamic(() => loadChunk(() => loadRecharts().then((m) => m.HStack), CHART), { ssr: false, loading: ChartLoading })
/** Vertical stacked columns; the stack total sits on the cap so a short column stays readable. */
export const VStack = dynamic(() => loadChunk(() => loadRecharts().then((m) => m.VStack), CHART), { ssr: false, loading: ChartLoading })
/** Single-series horizontal bars with the value at the tip. */
export const HBars = dynamic(() => loadChunk(() => loadRecharts().then((m) => m.HBars), CHART), { ssr: false, loading: ChartLoading })
/** Single-series columns, one colour per column. */
export const VBars = dynamic(() => loadChunk(() => loadRecharts().then((m) => m.VBars), CHART), { ssr: false, loading: ChartLoading })
/** A scatter, one Scatter per colour group so the legend names each. */
export const Dots = dynamic(() => loadChunk(() => loadRecharts().then((m) => m.Dots), CHART), { ssr: false, loading: ChartLoading })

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
