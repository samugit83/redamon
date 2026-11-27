'use client'

/**
 * Insights' small parts: chips in the board's palette, a themed select-only
 * combobox, a pressed-button toggle, segmented bars, legends, and the chart
 * colours read from the theme. Colour comes only from tokens.
 */
import { useEffect, useId, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react'
import { Check, ChevronDown } from 'lucide-react'
import { getChartTokens, type ChartColors } from '@/app/insights/utils/chartTheme'
import { DISPOSITION_TITLE, LABEL_SHORT, TIER_NAME, sourceLabel, type Tier } from '@/lib/insights/vocab'
import type { Disposition } from '@/lib/triage/disposition'
import { cx } from './cx'

const EMPTY = {} as ChartColors

/**
 * The chart palette of the current theme, read again on every data-theme switch.
 * Empty on the first render (server and client alike), so hydration matches.
 */
function subscribeTheme(onChange: () => void): () => void {
  const mo = new MutationObserver(onChange)
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
  return () => mo.disconnect()
}
const themeSnapshot = () => document.documentElement.getAttribute('data-theme') ?? 'dark'
const serverThemeSnapshot = () => ''

export function useChartColors(): ChartColors {
  const theme = useSyncExternalStore(subscribeTheme, themeSnapshot, serverThemeSnapshot)
  return useMemo(() => (theme ? getChartTokens() : EMPTY), [theme])
}

export const tierColor = (c: ChartColors, t: Tier) => c[`chart-tier-${t.slice(1)}` as keyof ChartColors]
export const dispColor = (c: ChartColors, d: Disposition) => c[`chart-disp-${d}` as keyof ChartColors]

/** Ink for a label set inside a fill: dark ink on a light step, light ink otherwise (WCAG). */
export function inkOn(fill: string | undefined): 'dark' | 'light' {
  const m = /^#?([0-9a-f]{6})$/i.exec((fill || '').trim())
  if (!m) return 'light'
  const lum = [0, 2, 4].map(i => parseInt(m[1].slice(i, i + 2), 16) / 255)
    .map(v => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  const L = 0.2126 * lum[0] + 0.7152 * lum[1] + 0.0722 * lum[2]
  return (L + 0.05) / 0.05 > 1.05 / (L + 0.05) ? 'dark' : 'light'
}

export function TierChip({ tier, sm }: { tier: Tier; sm?: boolean }) {
  return <span className={cx('chip', tier, sm && 'sm')} title={TIER_NAME[tier]}>{tier} · {TIER_NAME[tier]}</span>
}

export function DispChip({ d }: { d: Disposition }) {
  return <span className={cx('chip', d)}>{DISPOSITION_TITLE[d]}</span>
}

const signalClass = (s: string) => (s === 'KEV' ? 'kev' : s === 'proven' || s === 'validated' ? 'proof' : '')

export function Signals({ list, max = 3 }: { list?: string[] | null; max?: number }) {
  if (!list?.length) return <span className={cx('faint')}>—</span>
  return (
    <span className={cx('signals')}>
      {list.slice(0, max).map(s => <span key={s} className={cx('signal', signalClass(s))}>{s}</span>)}
      {list.length > max && <span className={cx('signal')}>+{list.length - max}</span>}
    </span>
  )
}

export function Sev({ s }: { s: string }) {
  const k = (s || 'unknown').toLowerCase()
  return <span className={cx('sev', k)}>{k}</span>
}

const LABEL_COLOR: Record<string, string> = {
  Vulnerability: 'var(--node-vulnerability)', Secret: 'var(--color-amber-500)', JsReconFinding: 'var(--color-violet-500)',
  MultiscannerFinding: 'var(--color-orange-500)', GithubSecret: 'var(--color-amber-600)', GithubSensitiveFile: 'var(--color-yellow-600)',
  MalPackageFinding: 'var(--color-pink-600)', ExploitGvm: 'var(--color-red-700)',
}

export function LabelTag({ label, source }: { label: string; source?: string | null }) {
  return (
    <span className={cx('label-tag')}>
      <i style={{ '--c': LABEL_COLOR[label] ?? 'var(--text-tertiary)' } as CSSProperties} />
      {LABEL_SHORT[label] ?? label}
      {source ? <span className={cx('faint')}>· {sourceLabel(source)}</span> : null}
    </span>
  )
}

export interface CardProps {
  icon?: React.ComponentType<{ size?: number; className?: string }>
  title?: ReactNode
  sub?: ReactNode
  actions?: ReactNode
  children?: ReactNode
  flush?: boolean
  foot?: ReactNode
  className?: string
  id?: string
}

export function Card({ icon: Icon, title, sub, actions, children, flush, foot, className, id }: CardProps) {
  return (
    <section className={`${cx('card')} ${className ?? ''}`} id={id}>
      {(title || actions) && (
        <header className={cx('card-h')}>
          {Icon && <Icon size={15} className={cx('ic')} />}
          <div style={{ minWidth: 0 }}>
            {title && <h2 className={cx('card-t')}>{title}</h2>}
            {sub && <div className={cx('card-s')}>{sub}</div>}
          </div>
          {actions && <div className={cx('actions')}>{actions}</div>}
        </header>
      )}
      <div className={cx('card-b', flush && 'flush')}>{children}</div>
      {foot && <footer className={cx('card-f')}>{foot}</footer>}
    </section>
  )
}

export interface SelectOption { value: string; label: string; meta?: ReactNode }

/** Select-only combobox: a themed menu, arrow keys, Home/End, Enter, Escape, focus back to the trigger. */
export function Select({ value, options, onChange, label, width }: {
  value: string; options: SelectOption[]; onChange: (v: string) => void; label?: string; width?: number
}) {
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const ref = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const listId = useId()
  const curIndex = Math.max(0, options.findIndex(o => o.value === value))
  useEffect(() => {
    if (!open) return
    const off = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', off)
    return () => document.removeEventListener('mousedown', off)
  }, [open])
  const openMenu = () => { setActive(curIndex); setOpen(true) }
  const choose = (i: number) => { onChange(options[i].value); setOpen(false); trigger.current?.focus() }
  const onKey = (e: KeyboardEvent) => {
    if (!open && ['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(e.key)) { e.preventDefault(); openMenu(); return }
    if (!open) return
    if (e.key === 'Escape') { e.preventDefault(); setOpen(false); trigger.current?.focus() }
    else if (e.key === 'ArrowDown') { e.preventDefault(); setActive(a => Math.min(options.length - 1, a + 1)) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(a => Math.max(0, a - 1)) }
    else if (e.key === 'Home') { e.preventDefault(); setActive(0) }
    else if (e.key === 'End') { e.preventDefault(); setActive(options.length - 1) }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(active) }
    else if (e.key === 'Tab') setOpen(false)
  }
  const cur = options[curIndex]
  return (
    <div className={cx('sel')} ref={ref}>
      <button type="button" ref={trigger} className={cx('sel-trigger')} style={width ? { minWidth: width } : undefined}
        onClick={() => (open ? setOpen(false) : openMenu())} onKeyDown={onKey}
        role="combobox" aria-haspopup="listbox" aria-expanded={open} aria-controls={listId}
        aria-activedescendant={open ? `${listId}-${active}` : undefined}
        aria-label={label ? `${label}: ${cur?.label ?? ''}` : cur?.label}>
        {label && <span className={cx('lbl')}>{label}</span>}<span>{cur?.label}</span><ChevronDown size={13} className={cx('chev')} />
      </button>
      {open && (
        <div className={cx('sel-menu')} role="listbox" id={listId}>
          {options.map((o, i) => (
            <div key={o.value} id={`${listId}-${i}`} role="option" aria-selected={o.value === value}
              className={cx('sel-opt', i === active && 'active')} onMouseEnter={() => setActive(i)}
              onMouseDown={e => e.preventDefault()} onClick={() => choose(i)}>
              <span className={cx('check')}>{o.value === value && <Check size={13} />}</span>{o.label}
              {o.meta != null && <span className={cx('meta')}>{o.meta}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

/** A small toggle group: pressed buttons, never a tablist (it switches a view, not panels). */
export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string
}) {
  return (
    <span className={cx('segctl')} role="group" aria-label={label}>
      {options.map(o => (
        <button key={o.value} type="button" aria-pressed={o.value === value} className={cx(o.value === value && 'on')}
          onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </span>
  )
}

/** Keyboard activation for a focusable row or card that is not a button. */
export const activate = (fn: () => void) => (e: KeyboardEvent) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn() }
}

export interface Part { label: string; value: number; color: string }

/** One whole split into parts; thin (8px) or tall (26px, values inside when they fit). */
export function SegBar({ parts, tall, total }: { parts: Part[]; tall?: boolean; total?: number }) {
  const sum = total ?? parts.reduce((s, p) => s + p.value, 0)
  if (!sum) return <div className={cx('seg', tall && 'tall')} />
  return (
    <div className={cx('seg', tall && 'tall')} role="img" aria-label={parts.map(p => `${p.label} ${p.value}`).join(', ')}>
      {parts.filter(p => p.value > 0).map(p => {
        const pct = (p.value / sum) * 100
        return (
          <span key={p.label} title={`${p.label}: ${p.value}`} className={cx(inkOn(p.color) === 'dark' && 'dark-ink')}
            style={{ width: `${pct}%`, background: p.color }}>
            {tall && pct > 9 ? p.value.toLocaleString() : ''}
          </span>
        )
      })}
    </div>
  )
}

export function Legend({ items }: { items: { label: string; color: string; value?: number | null }[] }) {
  return (
    <div className={cx('legend')}>
      {items.map(i => (
        <span key={i.label}>
          <i style={{ '--c': i.color } as CSSProperties} />{i.label}
          {i.value != null && <b>{i.value.toLocaleString()}</b>}
        </span>
      ))}
    </div>
  )
}

export const fmt = (n: number | null | undefined) => (n == null ? '—' : n.toLocaleString())

export function ago(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return 'never'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return 'unknown'
  const mins = Math.max(0, Math.round((now - t) / 60000))
  if (mins < 60) return `${mins} min ago`
  const h = Math.round(mins / 60)
  if (h < 48) return `${h} h ago`
  return `${Math.round(h / 24)} days ago`
}

/** "Unknown" as a word, never a zero. */
export function Unknown({ children = 'unknown' }: { children?: ReactNode }) {
  return <span className={cx('status', 'unknown')}>{children}</span>
}
