'use client'

import { useEffect } from 'react'
import { useQuery, useQueryClient, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'
import { permissionsUrl, type AccountPermissionsView } from '@/components/admin/permissionModel'

/**
 * What the signed-in person holds and why, GET /api/users/[own id]/permissions: My permissions on
 * the account page, and what the person may give on the Users and permission-set screens (X-2).
 * One query per person. It is dropped on an identity change (act-as, sign-out: the provider resets
 * the whole cache) and invalidated by any 403 a query or a mutation meets, since a refusal can mean
 * an administrator has just changed what the person holds (`useOwnPermissionsSync`).
 */
export const OWN_PERMISSIONS_READ_FAILED = 'Could not read your own permissions'

export function ownPermissionsQuery(selfId: string) {
  return {
    queryKey: userKeys.permissions(selfId),
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      fetchJson<AccountPermissionsView>(permissionsUrl(selfId), { signal, cache: 'no-store' }, OWN_PERMISSIONS_READ_FAILED),
    ...queryClass.slow,
  }
}

export function useOwnPermissions(selfId: string | null | undefined, { enabled = true }: { enabled?: boolean } = {}) {
  useOwnPermissionsSync()
  return useQuery({ ...ownPermissionsQuery(selfId ?? ''), enabled: enabled && !!selfId })
}

/** The person's permissions for a flow that reads them with other lists, from the cache while fresh. */
export function readOwnPermissions(client: QueryClient, selfId: string): Promise<AccountPermissionsView> {
  return client.fetchQuery(ownPermissionsQuery(selfId))
}

const PERMISSIONS_RESOURCE = userKeys.permissions('')[0]
const isPermissionsKey = (key: QueryKey) => key[0] === PERMISSIONS_RESOURCE
const isForbidden = (error: unknown) => (error as { status?: unknown } | null)?.status === 403

/** Every cached permissions answer is stale; the ones on screen read again, sharing a read in flight. */
export function invalidatePermissions(client: QueryClient): Promise<void> {
  return client.invalidateQueries({ predicate: (query) => isPermissionsKey(query.queryKey) }, { cancelRefetch: false })
}

/**
 * Invalidate the cached permissions on any 403 from a query or a mutation of `client`. Returns the
 * unsubscribe. A 403 from a permissions read itself is left alone: invalidating it would read it
 * again and meet the same 403.
 */
export function subscribePermissionsTo403(client: QueryClient): () => void {
  const offQueries = client.getQueryCache().subscribe((event) => {
    if (event.type !== 'updated' || event.action.type !== 'error') return
    if (!isForbidden(event.action.error) || isPermissionsKey(event.query.queryKey)) return
    void invalidatePermissions(client)
  })
  const offMutations = client.getMutationCache().subscribe((event) => {
    if (event.type !== 'updated' || event.action.type !== 'error') return
    if (isForbidden(event.action.error)) void invalidatePermissions(client)
  })
  return () => { offQueries(); offMutations() }
}

// One subscription per client however many components ask for it.
const subscriptions = new WeakMap<QueryClient, { count: number; off: () => void }>()

/**
 * Keeps the 403 subscription while a component that reads permissions is mounted. Every reader
 * calls it (useOwnPermissions does); mounted once in the app shell it would also cover a 403 met
 * while no reader is on screen.
 */
export function useOwnPermissionsSync(): void {
  const client = useQueryClient()
  useEffect(() => {
    const held = subscriptions.get(client)
    if (held) held.count += 1
    else subscriptions.set(client, { count: 1, off: subscribePermissionsTo403(client) })
    return () => {
      const current = subscriptions.get(client)
      if (!current) return
      current.count -= 1
      if (current.count === 0) {
        current.off()
        subscriptions.delete(client)
      }
    }
  }, [client])
}
