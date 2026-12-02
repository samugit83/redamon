'use client'

import { useEffect } from 'react'
import { useQueryClient, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { userKeys } from '@/lib/queryKeys'

/**
 * The 403 half of the person's own permissions cache (useOwnPermissions): a refusal anywhere can
 * mean an administrator has just changed what the person holds, so every cached permissions answer
 * is invalidated. A module of its own, without the permission model, because the app shell mounts it.
 */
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
 * Keeps the 403 subscription while it is mounted. QueryProvider mounts it once for the app, so a 403
 * met while no permissions reader is on screen still invalidates the cached answer; a reader calls it
 * too (useOwnPermissions does) and shares that one subscription, which also covers a tree rendered
 * without QueryProvider.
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
