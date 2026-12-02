'use client'

import { useInfiniteQuery, type InfiniteData, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { keepPreviousWithin } from '@/lib/queryKeys'
import type { ApiError } from '@/lib/apiError'

/**
 * The admin console's cached reads. Each list is `[resource, query string]`; the call without the
 * query is the family a row action patches, every filter's copy at once. What a row offers depends
 * on who reads it, and an identity change clears the cache, so no key names the person.
 */
export const adminKeys = {
  users: (query?: string) => (query === undefined ? (['admin-users'] as const) : (['admin-users', query] as const)),
  /** One account's detail (GET /api/admin/users/[id]), whose `user` is its directory row. */
  user: (id: string) => ['admin-user', id] as const,
  userTokens: (id: string) => ['admin-user-tokens', id] as const,
  projects: (query?: string) => (query === undefined ? (['admin-projects'] as const) : (['admin-projects', query] as const)),
  /** The shares listed under one row of the Projects section. */
  projectShares: (projectId?: string) =>
    projectId === undefined ? (['admin-project-shares'] as const) : (['admin-project-shares', projectId] as const),
  shares: (query?: string) => (query === undefined ? (['admin-shares'] as const) : (['admin-shares', query] as const)),
  audit: (query?: string) => (query === undefined ? (['admin-audit'] as const) : (['admin-audit', query] as const)),
  /** Who holds one permission set or admin profile (the directory's `?set=` page). */
  setHolders: (setId: string) => ['admin-set-holders', setId] as const,
}

interface ConsolePage {
  nextCursor: string | null
}

/**
 * One cursor-paged console list. "Load more" appends a page to the cached list, so a row action
 * that patches the cache keeps every page reached (ADM-3). Always stale: a return to the section
 * shows the rows it left and reads them again. A filter change keeps the previous answer as
 * placeholder data, so the page can keep what does not depend on the rows (the set filter's
 * options) while it says the new rows are loading.
 */
export function useConsoleList<P extends ConsolePage>(
  family: QueryKey,
  query: string,
  read: (cursor: string | null, signal: AbortSignal) => Promise<P>,
) {
  return useInfiniteQuery<P, ApiError, InfiniteData<P>, QueryKey, string | null>({
    queryKey: [...family, query],
    initialPageParam: null,
    queryFn: ({ pageParam, signal }) => read(pageParam, signal),
    getNextPageParam: (last) => last.nextCursor,
    staleTime: 0,
    placeholderData: keepPreviousWithin(family),
  })
}

/** The rows of every page, and the latest page's own fields (total, options, actions). */
export function pagesOf<P extends ConsolePage, R>(data: InfiniteData<P> | undefined, rowsOf: (page: P) => R[]) {
  if (!data || data.pages.length === 0) return null
  return { last: data.pages[data.pages.length - 1], rows: data.pages.flatMap(rowsOf) }
}

/**
 * Rewrites the rows of every cached list of `family` in place, every page kept. A row that `edit`
 * leaves out is gone from the list, and `total` counts it out. The cursors are keyset positions
 * (created-at and id), not row references, so a removed row moves no page.
 */
export function editRows<R>(client: QueryClient, family: QueryKey, field: string, edit: (rows: R[]) => R[]): void {
  client.setQueriesData<InfiniteData<Record<string, unknown>>>({ queryKey: family }, (data) => {
    if (!data?.pages) return data
    let removed = 0
    const pages = data.pages.map((page) => {
      const before = (page[field] as R[] | undefined) ?? []
      const after = edit(before)
      removed += before.length - after.length
      return after === before ? page : { ...page, [field]: after }
    })
    if (pages.every((page, i) => page === data.pages[i])) return data
    return {
      ...data,
      pages: removed === 0 ? pages : pages.map((page) =>
        typeof page.total === 'number' ? { ...page, total: Math.max(0, page.total - removed) } : page),
    }
  })
}
