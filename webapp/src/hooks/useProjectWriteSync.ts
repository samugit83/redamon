'use client'

import { useEffect } from 'react'
import { useQueryClient, type QueryClient } from '@tanstack/react-query'
import { isNewerVersion, onAnyProjectWrite, versionOf } from '@/lib/projectVersion'
import { projectKeys } from '@/lib/queryKeys'

type Row = Record<string, unknown>

/**
 * Bring `projectKeys.row(id)` up to an announced write (R#24): merge the row the writer answered
 * with, or read the row again when only its new `updatedAt` is known.
 *
 * Merged, not set: the PUT's answer lacks fields the GET adds (the person's access), and a cache
 * entry nobody has read is left alone for the same reason. A read in flight may have left before
 * the write, so its answer is never trusted over it: the row is read again instead.
 */
export function syncProjectWrite(queryClient: QueryClient, projectId: string, updatedAt: string, row?: Row): void {
  const key = projectKeys.row(projectId)
  const held = queryClient.getQueryData<Row>(key)
  if (held && !isNewerVersion(updatedAt, versionOf(held.updatedAt))) return
  const fetching = queryClient.getQueryState(key)?.fetchStatus === 'fetching'
  if (row && held && !fetching) {
    queryClient.setQueryData<Row>(key, { ...held, ...row })
    return
  }
  void queryClient.invalidateQueries({ queryKey: key, exact: true })
}

/** Mounted once, by QueryProvider: every announced project write reaches the cache. */
export function useProjectWriteSync(): void {
  const queryClient = useQueryClient()
  useEffect(
    () => onAnyProjectWrite((projectId, updatedAt, row) => syncProjectWrite(queryClient, projectId, updatedAt, row)),
    [queryClient],
  )
}
