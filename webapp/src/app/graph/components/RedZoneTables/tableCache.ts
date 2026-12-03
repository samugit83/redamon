'use client'

import { useCallback } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { projectKeys } from '@/lib/queryKeys'

/**
 * How long the rows of a table nobody shows stay cached. A return inside it draws them at once,
 * and reads again behind them once they are stale. Shorter than the app's 5 min because about 20
 * sheets of up to 200k rows each (REDZONE_ROW_CAP) would otherwise sit in memory.
 */
export const TABLE_GC_MS = 60_000

/**
 * What every cached /graph table adds to its read. A mount asks again, behind the rows it draws
 * from the cache: a scan, an agent, MCP or another tab may have written the graph while the
 * table was not shown, and none of them tells this tab. A tab shown again asks once stale.
 */
export const TABLE_READ = {
  gcTime: TABLE_GC_MS,
  refetchOnMount: 'always',
  refetchOnWindowFocus: true,
} as const

export interface InvalidateTablesOptions {
  /**
   * Leave a read already out to finish instead of restarting it: a scan's log lines come faster
   * than a large sheet reads, and restarting it on each would never let one land.
   */
  keepReadsInFlight?: boolean
}

/**
 * Every table of the /graph page reads `projectId`'s data again: the one on screen now, the
 * others when next shown. For a change the table routes answer differently after, which a
 * cached sheet would otherwise go on showing until it is stale: a mute or an unmute (every
 * route filters muted nodes out), a rule apply, a scan's writes and its end, an agent's tool,
 * a version activated.
 */
export function useInvalidateGraphTables(projectId: string | null) {
  const client = useQueryClient()
  return useCallback((options?: InvalidateTablesOptions) => {
    if (!projectId) return
    void client.invalidateQueries(
      { queryKey: projectKeys.table(projectId) },
      { cancelRefetch: options?.keepReadsInFlight !== true },
    )
  }, [client, projectId])
}
