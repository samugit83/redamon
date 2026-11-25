'use client'

import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { InsightsSummary } from '@/lib/insights/types'
import { cx } from '../../ui/cx'
import type { InsightsState, StatePatch } from '../../insightsUrl'
import { BoardAccessNotice } from '../overview/OverviewCards'
import { Card } from '../../ui/primitives'
import { Worklist } from './Worklist'
import type { WorkRow } from './rows'

/**
 * The Findings tab: the facet charts above the worklist filter it in place,
 * the worklist is the board's rows, and the charts below explain them.
 */
export function FindingsTab({ projectId, s, rows, boardState, boardTotal, leadsKnown, state, set, onOpen, proofKinds }: {
  projectId: string; s: InsightsSummary; rows: WorkRow[]; boardState: 'ok' | 'loading' | 'forbidden' | 'error'
  boardTotal: number; leadsKnown: boolean; state: InsightsState; set: (p: StatePatch, o?: { replace?: boolean }) => void
  onOpen: (r: WorkRow) => void; proofKinds?: Map<string, string>; c?: ChartColors
}) {
  if (boardState === 'forbidden') return <Card><BoardAccessNotice /></Card>
  return (
    <div className={cx('col')}>
      {boardState === 'loading' ? <Card><div className={cx('loading')}>Reading the Priority Board…</div></Card>
        : boardState === 'error' ? <Card><div className={cx('err')}>The Priority Board rows could not be read.</div></Card>
          : <Worklist projectId={projectId} rows={rows} boardTotal={boardTotal} showLeadsToggle={leadsKnown} s={s}
              state={state} set={set} onOpen={onOpen} proofKinds={proofKinds} />}
    </div>
  )
}
