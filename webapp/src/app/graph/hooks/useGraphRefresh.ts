'use client'

import { useCallback, useEffect, useRef } from 'react'
import { useRefreshInsights } from '@/app/insights/hooks/useInsights'
import { useInvalidateGraphTables, type InvalidateTablesOptions } from '../components/RedZoneTables/tableCache'

/** A scan's log lines come in bursts: the graph and the tables are asked again at most this often. */
export const SCAN_REFRESH_MS = 1500

/**
 * The server keeps a project's graph for 10 s (GRAPH_CACHE_TTL_MS in api/graph/config.ts; the
 * test keeps this just past it) and the agent writes Neo4j without telling it, so a read right
 * after the agent's last write can get the copy from before it. One more read once that copy has
 * expired picks the write up; it is a 304 when the first read already had it.
 */
export const AGENT_WRITE_TRAILING_MS = 10_000 + 500

/**
 * The /graph page's answers to a write it was told about. The map, every table and Insights read
 * the same graph, so each answer reaches all of them: the table on screen asks again, the others
 * (and /insights) when next shown.
 *
 * - `invalidateGraphReads`: every read of the graph but the map's.
 * - `refetchGraphAndTables`: a write the webapp made and is done with (a mute, a rule apply, a
 *   deleted node): its route already dropped the server's cached graph.
 * - `refreshDuringScan`: a scan's log line, debounced. A table read still out is left to finish
 *   rather than restarted, so a large sheet still lands while the scan writes.
 * - `refreshAfterAgentWrite`: an agent's tool or turn: refetchGraphAndTables, and the map once
 *   more after the last of a burst (AGENT_WRITE_TRAILING_MS).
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

  const trailingRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const refreshAfterAgentWrite = useCallback(() => {
    refetchGraphAndTables()
    if (trailingRef.current) clearTimeout(trailingRef.current)
    trailingRef.current = setTimeout(() => {
      trailingRef.current = null
      void refetchGraph()
    }, AGENT_WRITE_TRAILING_MS)
  }, [refetchGraphAndTables, refetchGraph])

  useEffect(() => () => {
    if (timerRef.current) clearTimeout(timerRef.current)
    if (trailingRef.current) clearTimeout(trailingRef.current)
  }, [])

  return { invalidateGraphReads, refetchGraphAndTables, refreshDuringScan, refreshAfterAgentWrite }
}
