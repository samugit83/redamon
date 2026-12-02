'use client'

import { useCallback, useEffect, useState } from 'react'

/**
 * Past this, the deferred reads start even if the graph has not answered: on a
 * huge project the toolbar's indicators must not stay blank for the whole read.
 */
export const AFTER_GRAPH_MAX_WAIT_MS = 5000

/**
 * Holds back the /graph reads that nothing on first paint needs (download
 * probes, tunnel and session pollers, GVM availability, the emergency-stop
 * scope) until the graph read has answered, so they do not queue ahead of it.
 *
 * `ready` latches: once the page has settled, a later refetch does not hold
 * anything back again. `settle(answered)` is called during render, after the
 * graph query, because the readers it gates are declared before that query.
 */
export function useAfterGraph(maxWaitMs = AFTER_GRAPH_MAX_WAIT_MS) {
  const [ready, setReady] = useState(false)

  useEffect(() => {
    if (ready) return
    const timer = setTimeout(() => setReady(true), maxWaitMs)
    return () => clearTimeout(timer)
  }, [ready, maxWaitMs])

  // A render-phase update must be conditional, or every render schedules another.
  const settle = useCallback((answered: boolean) => {
    if (answered && !ready) setReady(true)
  }, [ready])

  return { ready, settle }
}
