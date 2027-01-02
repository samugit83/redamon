'use client'

import { ArrowRight, CircleDashed, EyeOff, Info, ShieldCheck } from 'lucide-react'
import type { InsightsSummary } from '@/lib/insights/types'
import type { Disposition } from '@/lib/triage/disposition'
import { fmt, TierChip } from '../ui/primitives'
import { cx } from '../ui/cx'

const CARDS: { key: Disposition; label: string; icon: typeof ShieldCheck; meaning: string }[] = [
  { key: 'reportable', label: 'Reportable', icon: ShieldCheck, meaning: 'Proven, or confirmed by a person' },
  { key: 'candidate', label: 'Candidates', icon: CircleDashed, meaning: 'Might be real · verify before reporting' },
  { key: 'info', label: 'Info', icon: Info, meaning: 'No impact, even if real' },
  { key: 'excluded', label: 'Excluded', icon: EyeOff, meaning: 'A person called it false, or it was resolved' },
]

/** The four disposition cards of the counted set; a card opens the worklist on its disposition. */
export function DispositionCards({ s, onOpen }: { s: InsightsSummary; onOpen: (d: Disposition) => void }) {
  const d = s.disposition
  const foot = (key: Disposition) => {
    if (key === 'reportable') {
      const tiers = (['T1', 'T2', 'T3'] as const).filter(t => (s.reportableTiers?.[t] ?? 0) > 0)
      if (!d?.reportable) return <span>None proven yet</span>
      // The agent's proof and a person's Real count before a run gives a tier.
      return tiers.length ? tiers.map(t => <TierChip key={t} tier={t} sm />) : <span>Not ranked yet</span>
    }
    if (key === 'candidate') {
      const top = s.blockers?.[0]
      return <span>{top ? <>Top gap · <b>{top.blocker}</b> {fmt(top.count)}</> : '—'}</span>
    }
    if (key === 'info') {
      const n = s.infoSplit?.publicKeys
      return <span>{n == null ? 'public keys unknown' : `${fmt(n)} ${n === 1 ? 'key' : 'keys'} public by design`}</span>
    }
    const j = s.judged
    return <span>{j ? `${fmt(j.personFalsePositive)} false positive (a person) · ${
      j.personDuplicate ? `${fmt(j.personDuplicate)} same as another · ` : ''}${fmt(j.resolved)} resolved` : 'breakdown unknown'}</span>
  }
  return (
    <div className={cx('dcards')}>
      {CARDS.map(c => (
        <button key={c.key} type="button" className={cx('dcard', c.key)} onClick={() => onOpen(c.key)}
          aria-label={`${c.label}: ${d ? fmt(d[c.key]) : 'unknown'}. Open the worklist`}>
          <div className={cx('dcard-top')}><span className={cx('dcard-label')}>{c.label}</span><span className={cx('dcard-icon')}><c.icon size={14} /></span></div>
          <div className={cx('dcard-value')}>{d ? fmt(d[c.key]) : '—'}</div>
          <div className={cx('dcard-meaning')}>{c.meaning}</div>
          {c.key === 'reportable' && (s.agentFindings?.reportable ?? 0) > 0 && (
            <div className={cx('dcard-meaning')} data-testid="reportable-by-agent">
              {fmt(s.agentFindings!.reportable)} found by the RedAmon agent
            </div>
          )}
          <div className={cx('dcard-foot')}>{foot(c.key)}<ArrowRight size={13} className={cx('arrow')} /></div>
        </button>
      ))}
    </div>
  )
}

/** "N counted · not counted: …": the reconciliation the worklist footer repeats. */
export function ScopeNote({ s }: { s: InsightsSummary }) {
  return (
    <div className={cx('scope-note')}>
      <span>{fmt(s.total)} counted: all eight finding types, muted and no-longer-reported excluded, Priority Board disposition rules</span>
      <span>·</span>
      <span>
        not counted: {fmt(s.leadsPending)} leads for the agent awaiting its confirmation, {fmt(s.stale)} no longer reported by their scanner, {fmt(s.muted)} muted
      </span>
    </div>
  )
}
