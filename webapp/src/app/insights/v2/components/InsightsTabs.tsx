'use client'

import { useRef, type KeyboardEvent } from 'react'
import { Bug, Layers, ListFilter, Network, Route } from 'lucide-react'
import type { View } from '../insightsUrl'
import { fmt } from '../ui/primitives'
import { cx } from '../ui/cx'

export const TABS: { id: View; label: string; icon: typeof Layers }[] = [
  { id: 'overview', label: 'Overview', icon: Layers },
  { id: 'findings', label: 'Findings', icon: ListFilter },
  { id: 'cves', label: 'CVEs & exploits', icon: Bug },
  { id: 'surface', label: 'Attack surface', icon: Network },
  { id: 'chains', label: 'Agent chains', icon: Route },
]

/** The ARIA tabs pattern: one tab stop, arrow keys move and select, Home/End jump. */
export function InsightsTabs({ view, onSelect, total }: { view: View; onSelect: (v: View) => void; total: number | null }) {
  const refs = useRef<Partial<Record<View, HTMLButtonElement | null>>>({})
  const move = (e: KeyboardEvent, i: number) => {
    const n = TABS.length
    const to = e.key === 'ArrowRight' ? (i + 1) % n : e.key === 'ArrowLeft' ? (i - 1 + n) % n
      : e.key === 'Home' ? 0 : e.key === 'End' ? n - 1 : null
    if (to === null) return
    e.preventDefault()
    onSelect(TABS[to].id)
    refs.current[TABS[to].id]?.focus()
  }
  return (
    <div className={cx('tabs')} role="tablist" aria-label="Insights views">
      {TABS.map((t, i) => (
        <button key={t.id} id={`insights-tab-${t.id}`} ref={el => { refs.current[t.id] = el }} type="button" role="tab"
          aria-selected={view === t.id} aria-controls={`insights-panel-${t.id}`} tabIndex={view === t.id ? 0 : -1}
          className={cx('tab', view === t.id && 'on')} onClick={() => onSelect(t.id)} onKeyDown={e => move(e, i)}>
          <t.icon size={14} />{t.label}
          {t.id === 'findings' && total != null && <span className={cx('badge')}>{fmt(total)}</span>}
        </button>
      ))}
    </div>
  )
}
