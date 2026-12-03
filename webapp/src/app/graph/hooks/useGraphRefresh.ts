'use client'

import { useCallback, useEffect, useRef } from 'react'
import { useRefreshInsights } from '@/app/insights/hooks/useInsights'
import { useInvalidateGraphTables, type InvalidateTablesOptions } from '../components/RedZoneTables/tableCache'

/** A scan's log lines come in bursts: the graph and the tables are asked again at most this often. */
export const SCAN_REFRESH_MS = 1500

/**
 * The /graph page's answers to a write it was told about. The map, every table and Insights read
 * the same graph, so each answer reaches all of them: the table on screen asks again, the others
 * (and /insights) when next shown.
 *
 * - `invalidateGraphReads`: every read of the graph but the map's.
 * - `refetchGraphAndTables`: a write that is done (a mute, a rule apply, a deleted node, an
 *   agent's tool).
 * - `refreshDuringScan`: a scan's log line, debounced. A table read still out is left to finish
 *   rather than restarted, so a large sheet still lands while the scan writes.
 */
export function useGraphRefresh(projectId: string | null, refetchGraph: () => unknown) {
  const invalidateTables = useInvalidateGraphTables(projectId)
  const refreshInsights = useRefreshInsights()

  const invalidateGraphReads = useCallback((options?: InvalidateTablesOptions) => {
    if (!projectId) return
    invalidateTables(options)
    refreshInsights(projectId)
  }, [projectId, invalidateTables, refreshInsights])

  const refetchGraphAndTables = useCallback(() => {
    void refetchGraph()
    invalidateGraphReads()
  }, [refetchGraph, invalidateGraphReads])

  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const refreshDuringScan = useCallback(() => {
    if (timerRef.current) return
    timerRef.current = setTimeout(() => {
      timerRef.current = null
      void refetchGraph()
      invalidateGraphReads({ keepReadsInFlight: true })
    }, SCAN_REFRESH_MS)
  }, [refetchGraph, invalidateGraphReads])
  useEffect(() => () => {
    if (timerRef.current) clearTimeout(timerRef.current)
  }, [])

  return { invalidateGraphReads, refetchGraphAndTables, refreshDuringScan }
}
