'use client'

/**
 * The Recharts charts of Insights. Only ChartKit imports this module, through next/dynamic, so
 * Recharts and its d3 dependencies are a chunk fetched when a tab first draws one of these charts;
 * the Overview draws none (its flow is hand-written SVG). Card, table view and tooltip body live in
 * ChartKit.
 */
import type { ReactNode } from 'react'
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ScatterChart, Scatter, ZAxis,
  Cell, ReferenceLine, LabelList,
} from 'recharts'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import { cx } from '../../ui/cx'
import { TT, type Series, type TTPayload } from './ChartKit'

function axis(c: ChartColors) {
  return { tick: { fill: c['text-tertiary'], fontSize: 11 }, axisLine: false, tickLine: false }
}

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

/** Single-series columns, one colour per column: the score histogram. */
export function VBars({ c, data, cat, val, name, colorOf, tickFmt, interval, height = 220, onClick }: {
  c: ChartColors; data: Rows; cat: string; val: string; name: string; colorOf: (r: Row) => string
  tickFmt?: (v: string) => string; interval?: number; height?: number; onClick?: (row: Row) => void
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data as Row[]} margin={{ top: 6, right: 8, bottom: 0, left: -18 }} barCategoryGap={3}>
        <CartesianGrid vertical={false} stroke={c['border-subtle']} />
        <XAxis dataKey={cat} {...axis(c)} interval={interval} tickFormatter={tickFmt} />
        <YAxis {...axis(c)} allowDecimals={false} />
        <Tooltip cursor={{ fill: c['bg-tertiary'], opacity: 0.6 }} content={<TT />} />
        <Bar dataKey={val} name={name} radius={[4, 4, 0, 0]} isAnimationActive={false} cursor={onClick ? 'pointer' : undefined}
          onClick={onClick ? (e: unknown) => onClick(payloadOf(e)) : undefined}>
          {(data as Row[]).map((d, i) => <Cell key={i} fill={colorOf(d)} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}
