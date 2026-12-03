'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, STALE_TIME, userKeys } from '@/lib/queryKeys'

/**
 * An account's own LLM provider rows, GET /api/users/[id]/llm-providers, masked as every browser
 * gets them: the Global Settings list, the project form's provider gate and its Jev lookup read
 * one query per account (PROJ-6). Every write through the provider routes ends in
 * `invalidateProviderReads`, which also drops the model lists built from the old rows.
 */
export type LlmProviderRow = Record<string, unknown>

export const LLM_PROVIDERS_READ_FAILED = 'Could not read your LLM providers'

export function llmProvidersQuery(userId: string) {
  return {
    queryKey: userKeys.llmProviders(userId),
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      fetchJson<unknown>(`/api/users/${userId}/llm-providers`, { signal }, LLM_PROVIDERS_READ_FAILED),
    ...queryClass.slow,
  }
}

export function useLlmProviders<T = unknown>(
  userId: string | null | undefined,
  { enabled = true, select }: { enabled?: boolean; select?: (rows: unknown) => T } = {},
) {
  return useQuery({ ...llmProvidersQuery(userId ?? ''), enabled: enabled && !!userId, select })
}

/**
 * The rows for a one-off check. `fresh` reads the server even with a cached answer: a save that is
 * refused for "no provider" must not be decided on a list from before the person added one in
 * another tab.
 */
export function readLlmProviders(client: QueryClient, userId: string, { fresh = false }: { fresh?: boolean } = {}): Promise<unknown> {
  return client.fetchQuery({ ...llmProvidersQuery(userId), staleTime: fresh ? 0 : STALE_TIME.slow })
}

/**
 * After an instance provider was added, edited or removed: every account's provider rows and model
 * lists this tab holds, since whoever holds one of its permission sets picks its models.
 */
export function invalidateInstanceProviderReads(client: QueryClient): Promise<void> {
  return Promise.all([
    client.invalidateQueries({ queryKey: [userKeys.llmProviders('')[0]] }),
    client.invalidateQueries({ queryKey: [userKeys.models('')[0]] }),
  ]).then(() => undefined)
}

/** After one of the account's providers was added, edited or removed: its rows and its model lists. */
export function invalidateProviderReads(client: QueryClient, userId: string | null | undefined): Promise<void> {
  if (!userId) return Promise.resolve()
  return Promise.all([
    client.invalidateQueries({ queryKey: userKeys.llmProviders(userId) }),
    client.invalidateQueries({ queryKey: userKeys.models(userId) }),
  ]).then(() => undefined)
}
