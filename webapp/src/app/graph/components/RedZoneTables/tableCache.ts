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
 * Every table of the /graph page reads `projectId`'s data again: the one on screen now, the
 * others when next shown. For a change the table routes answer differently after, which a
 * cached sheet would otherwise go on showing until it is stale: a mute or an unmute (every
 * route filters muted nodes out), a rule apply, a scan that ended, a version activated.
 */
export function useInvalidateGraphTables(projectId: string | null) {
  const client = useQueryClient()
  return useCallback(() => {
    if (projectId) void client.invalidateQueries({ queryKey: projectKeys.table(projectId) })
  }, [client, projectId])
}
