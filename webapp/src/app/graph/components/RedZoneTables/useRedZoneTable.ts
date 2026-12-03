'use client'

import { useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { RedZoneTableResponse, RedZoneTableSlug } from './types'
import { TABLE_READ } from './tableCache'
import { fetchJson } from '@/lib/apiError'
import { projectKeys, queryClass } from '@/lib/queryKeys'

/** Every route under /api/analytics/redzone: the single sheets, plus the multi-sheet AI tables. */
export type RedZoneRoute = RedZoneTableSlug | 'aiSurface' | 'aiRisk'

/**
 * One /api/analytics/redzone route's answer, cached per project and route.
 *
 * A tab switch draws the cached rows at once and asks again behind them (TABLE_READ), and a
 * read behind rows already shown (a mount, stale, invalidated, Refresh) keeps them on screen:
 * `isLoading` is true only while there is nothing to show. A mute does not refetch here; the
 * page invalidates every table of the project (useInvalidateGraphTables), which also reaches the
 * sheets not mounted. Another project's rows are never shown: the key carries the project, and
 * the placeholder only bridges keys inside this project's tables.
 */
export function useRedZoneRoute<R>(route: RedZoneRoute, projectId: string | null) {
  const query = useQuery({
    queryKey: projectKeys.redzone(projectId ?? '', route),
    queryFn: ({ signal }) =>
      fetchJson<R>(`/api/analytics/redzone/${route}?projectId=${encodeURIComponent(projectId!)}`, { signal }, 'Failed to load'),
    enabled: !!projectId,
    ...queryClass.heavy(projectKeys.table(projectId ?? '')),
    ...TABLE_READ,
  })
  const { refetch: queryRefetch } = query
  // Stable, so the memoized shell its Refresh button sits in does not re-render for it.
  const refetch = useCallback(() => { void queryRefetch() }, [queryRefetch])
  return {
    data: query.data ?? null,
    isLoading: query.isLoading,
    error: query.error ? query.error.message : null,
    refetch,
  }
}

export function useRedZoneTable<T>(slug: RedZoneTableSlug, projectId: string | null) {
  return useRedZoneRoute<RedZoneTableResponse<T>>(slug, projectId)
}
