'use client'

/**
 * The view tabs with the state only they show: the unseen-row badges of the table tabs, the
 * sessions count, and the All Nodes search box with its counter (from the page's AllNodesView
 * store). A poll answer or a keystroke re-renders this leaf, not GraphPage.
 */
import { memo, useEffect, useMemo, type ComponentProps } from 'react'
import { ViewTabs } from '../ViewTabs'
import { useUnseenCounts } from '../../hooks/useUnseenCounts'
import { useActiveSessions } from '@/hooks/useActiveSessions'
import { searched, useAllNodesView, type AllNodesView } from '../../allNodesView'
import type { TableRow } from '../../hooks/useTableData'

type ViewTabsProps = ComponentProps<typeof ViewTabs>

export interface LiveViewTabsProps
  extends Omit<ViewTabsProps, 'unseenCounts' | 'unseenTotal' | 'sessionCount' | 'globalFilter' | 'onGlobalFilterChange' | 'filteredRows'> {
  projectId: string | null
  /** The graph read has answered (useAfterGraph): the polls wait for it. */
  afterGraphReady: boolean
  allNodesView: AllNodesView
  /** All Nodes' rows, for the counter until the table reports what it shows. */
  allNodesRows: readonly TableRow[]
}

export const LiveViewTabs = memo(function LiveViewTabs({
  projectId,
  afterGraphReady,
  allNodesView,
  allNodesRows,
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

  const { search, shown } = useAllNodesView(allNodesView)
  const filteredRows = useMemo(
    () => shown?.count ?? (search ? searched(allNodesRows, search).length : allNodesRows.length),
    [shown, search, allNodesRows],
  )

  return (
    <ViewTabs
      {...tabs}
      globalFilter={search}
      onGlobalFilterChange={allNodesView.setSearch}
      filteredRows={filteredRows}
      sessionCount={activeSessions.totalCount}
      unseenCounts={unseenCounts}
      unseenTotal={unseenTotal}
    />
  )
})
