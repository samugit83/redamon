'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchModelOptions, type ModelsByProvider } from '@/components/shared/modelOptions'
import { queryClass, STALE_TIME, userKeys } from '@/lib/queryKeys'

/**
 * The person's model list (POST /api/models) as every picker reads it: one query per person, so
 * the pickers, gates and tiles on a page make one request and the next page none for five minutes
 * (SET-1, PROJ-8). A person's provider change invalidates it (`invalidateProviderReads` in
 * useLlmProviders), and the server's own cache is dropped by the same change.
 *
 * Without a userId the agent lists only the providers of its own environment, a list of its own.
 */
export function modelOptionsQuery(userId: string | null | undefined) {
  return {
    queryKey: userKeys.models(userId ?? ''),
    queryFn: ({ signal }: { signal: AbortSignal }) => fetchModelOptions(userId, { signal }),
    ...queryClass.slow,
    // A listing asks every provider, up to a minute; a failure shows "Check again" instead.
    retry: false,
  }
}

export function useModelOptions(userId: string | null | undefined, { enabled = true }: { enabled?: boolean } = {}) {
  return useQuery<ModelsByProvider>({ ...modelOptionsQuery(userId), enabled })
}

/** The list for a flow that needs it once (a save that checks the person has a model). */
export function readModelOptions(client: QueryClient, userId: string | null | undefined): Promise<ModelsByProvider> {
  return client.fetchQuery({ ...modelOptionsQuery(userId), staleTime: STALE_TIME.slow })
}
