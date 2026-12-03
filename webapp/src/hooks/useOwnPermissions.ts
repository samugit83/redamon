'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'
import { permissionsUrl, type AccountPermissionsView } from '@/components/admin/permissionModel'
import { useOwnPermissionsSync } from './ownPermissionsSync'

export { invalidatePermissions, subscribePermissionsTo403, useOwnPermissionsSync } from './ownPermissionsSync'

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
