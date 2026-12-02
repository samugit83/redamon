'use client'

/**
 * The view tabs with the polls only they show: the unseen-row badges of the table tabs and the
 * sessions count. A changed answer re-renders this leaf, not GraphPage.
 */
import { memo, useEffect, type ComponentProps } from 'react'
import { ViewTabs } from '../ViewTabs'
import { useUnseenCounts } from '../../hooks/useUnseenCounts'
import { useActiveSessions } from '@/hooks/useActiveSessions'

type ViewTabsProps = ComponentProps<typeof ViewTabs>

export interface LiveViewTabsProps
  extends Omit<ViewTabsProps, 'unseenCounts' | 'unseenTotal' | 'sessionCount'> {
  projectId: string | null
  /** The graph read has answered (useAfterGraph): the polls wait for it. */
  afterGraphReady: boolean
}

export const LiveViewTabs = memo(function LiveViewTabs({
  projectId,
  afterGraphReady,
  ...tabs
}: LiveViewTabsProps) {
  const { activeView, tableViewMode = 'all' } = tabs

  // The sessions list, which the sessions tab reads every 3 s while it is on screen.
  const activeSessions = useActiveSessions({
    enabled: afterGraphReady || activeView === 'sessions',
    fastPoll: activeView === 'sessions',
  })

  // Unseen-row badges. The active tab is whichever table is on screen, so a tab
  // the user is reading stops counting as unseen while they read it.
  const {
    counts: unseenCounts,
    total: unseenTotal,
    markSeen: markTabSeen,
  } = useUnseenCounts(projectId, activeView === 'table' ? tableViewMode : null, afterGraphReady)

  // Clear a tab's badge the moment it is opened, rather than on the next poll:
  // a number that lingers for up to a poll interval after the user has looked
  // at the rows reads as "this is stuck", not "this is fresh".
  useEffect(() => {
    if (activeView !== 'table') return
    markTabSeen(tableViewMode)
  }, [activeView, tableViewMode, markTabSeen])

  return (
    <ViewTabs
      {...tabs}
      sessionCount={activeSessions.totalCount}
      unseenCounts={unseenCounts}
      unseenTotal={unseenTotal}
    />
  )
})
