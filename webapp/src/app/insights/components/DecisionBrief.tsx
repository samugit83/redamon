'use client'

import { ArrowRight } from 'lucide-react'
import type { InsightsSummary } from '@/lib/insights/types'
import { BLOCKER_NOT_TRIAGED } from '@/lib/triage/disposition'
import { TIER_NAME, TIERS } from '@/lib/insights/vocab'
import { fmt } from '../ui/primitives'
import { cx } from '../ui/cx'

/** "2 Act now, 1 Plan": the ranked reportable findings by tier, largest urgency first. */
function tierSplit(rt: InsightsSummary['reportableTiers']): string {
  if (!rt) return ''
  return TIERS.filter(t => rt[t] > 0).map(t => `${fmt(rt[t])} ${TIER_NAME[t]}`).join(', ')
}

function readyForReport(n: number): string {
  return `${fmt(n)} ${n === 1 ? 'finding is' : 'findings are'} ready for the report`
}

/**
 * What is proven, what needs validation, and the next step. Never an all-clear:
 * zero reportable findings on a project nobody triaged means nobody looked.
 */
export function DecisionBrief({ s, sourceUnreachable }: { s: InsightsSummary; sourceUnreachable: boolean }) {
  const d = s.disposition
  if (!d) {
    return (
      <div className={cx('brief', 'calm')} role="region" aria-label="Decision brief">
        <h2>The findings could not be counted</h2>
        <p>The disposition read failed, so this page claims nothing about what is proven. Refresh, or open the Priority Board.</p>
      </div>
    )
  }
  if (!s.triaged) {
    return (
      <div className={cx('brief', 'calm')} role="region" aria-label="Decision brief">
        <h2>{d.reportable ? `${readyForReport(d.reportable)}; nothing has been triaged yet` : 'Nothing here has been triaged yet'}</h2>
        {d.reportable ? (
          <p>
            Each is proven by the RedAmon agent or confirmed by a person. No Priority Board run has scored
            the {fmt(s.total)} counted findings, so none has an urgency yet and the other {fmt((s.total ?? 0) - d.reportable)} were
            never checked for proof. <b>This is not the whole picture.</b>
          </p>
        ) : (
          <p>
            {fmt(s.total)} findings are counted, but no Priority Board run has scored them, so none can be called proven by a run
            and none can be called noise. <b>Zero reportable findings is not an all-clear.</b>
          </p>
        )}
        <details>
          <summary><ArrowRight size={12} />Next steps</summary>
          <ol>
            <li>Open the <b>Priority Board</b> and run <b>Start Triage</b>.</li>
            {sourceUnreachable && <li>Collection status could not be read: check the recon orchestrator before trusting the inventory.</li>}
          </ol>
        </details>
      </div>
    )
  }
  const top = (s.blockers ?? []).find(b => b.blocker !== BLOCKER_NOT_TRIAGED)
  const rt = s.reportableTiers
  const notRanked = s.sections?.[1] ?? null
  return (
    <div className={cx('brief')} role="region" aria-label="Decision brief">
      <h2>{d.reportable ? readyForReport(d.reportable) : 'Nothing is proven yet'}</h2>
      <p>
        {d.reportable ? (
          <>{tierSplit(rt) ? <><b>{tierSplit(rt)}</b>: </> : null}each is proven by the RedAmon agent, an exploit or a validator, or confirmed by a person. </>
        ) : null}
        <b>{fmt(d.candidate)} candidates</b> still need validation
        {top ? <>; the most common gap is <b>“{top.blocker}”</b> ({fmt(top.count)})</> : null}.
        {notRanked ? <> {fmt(notRanked)} findings were found since the last run, or never triaged, and are not ranked yet.</> : null}
        {s.judged?.aiFlagged ? <> An AI review called {fmt(s.judged.aiFlagged)} of the candidates a false positive; they stay counted until a person decides.</> : null}
      </p>
      <details>
        <summary><ArrowRight size={12} />Next steps and what this page does not claim</summary>
        <ol>
          <li>Review the proof on the {fmt(d.reportable)} reportable findings, then agree an owner per <b>fix group</b> (Findings → Group by fix).</li>
          <li>Close the top validation gap: {top ? <b>{top.blocker}</b> : 'none recorded'}; the agent can confirm leads from the Priority Board.</li>
          <li>{notRanked ? <>Run triage again to rank the <b>{fmt(notRanked)} findings not triaged yet</b>.</> : 'A new scan can add findings a run has not ranked yet.'}</li>
          {sourceUnreachable && <li>Collection status could not be read: check the recon orchestrator before trusting the inventory.</li>}
          <li>Severity is a scanner’s claim; a CVE association is a lead, not a vulnerability. Zero reportable never means all-clear.</li>
        </ol>
      </details>
    </div>
  )
}
