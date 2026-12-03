'use client'

import { useCallback, useEffect, useRef } from 'react'
import { useInvalidateGraphTables } from '../components/RedZoneTables/tableCache'

/** A scan's log lines come in bursts: the graph and the tables are asked again at most this often. */
export const SCAN_REFRESH_MS = 1500

/**
 * The /graph page's answers to a write it was told about. The map and every table read the same
 * graph, so each answer reaches both: the table on screen asks again, the others when next shown.
 *
 * - `refetchGraphAndTables`: a write that is done (a mute, a rule apply, a deleted node, an
 *   agent's tool).
 * - `refreshDuringScan`: a scan's log line, debounced. A table read still out is left to finish
 *   rather than restarted, so a large sheet still lands while the scan writes.
 */
export function useGraphRefresh(projectId: string | null, refetchGraph: () => unknown) {
  const invalidateTables = useInvalidateGraphTables(projectId)

  const refetchGraphAndTables = useCallback(() => {
    void refetchGraph()
    invalidateTables()
  }, [refetchGraph, invalidateTables])

  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const refreshDuringScan = useCallback(() => {
    if (timerRef.current) return
    timerRef.current = setTimeout(() => {
      timerRef.current = null
      void refetchGraph()
      invalidateTables({ keepReadsInFlight: true })
    }, SCAN_REFRESH_MS)
  }, [refetchGraph, invalidateTables])
  useEffect(() => () => {
    if (timerRef.current) clearTimeout(timerRef.current)
  }, [])

  return { invalidateTables, refetchGraphAndTables, refreshDuringScan }
}
