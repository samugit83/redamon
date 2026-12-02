'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'

/**
 * The person's own settings, GET /api/users/[id]/settings, as the browser gets them: every key
 * masked, the saved feature models, the rotation counts and the tunnel hints. Read by the Global
 * Settings page, the project form and its key warnings, the model gate and lines, the AI drawer
 * and the graph page; one query per person, so a page makes one request for all of them (X-2,
 * PROJ-6). A save invalidates it: the PUT's answer is not the GET's (no tunnel hints, warnings),
 * and an identity change (act-as) clears it with the rest of the cache.
 */
export type UserSettingsAnswer = Record<string, unknown>

export const USER_SETTINGS_READ_FAILED = 'Could not read your settings'

export function userSettingsQuery(userId: string) {
  return {
    queryKey: userKeys.settings(userId),
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      fetchJson<UserSettingsAnswer>(`/api/users/${userId}/settings`, { signal }, USER_SETTINGS_READ_FAILED),
    ...queryClass.slow,
  }
}

export function useUserSettings<T = UserSettingsAnswer>(
  userId: string | null | undefined,
  { enabled = true, select }: { enabled?: boolean; select?: (data: UserSettingsAnswer) => T } = {},
) {
  return useQuery({ ...userSettingsQuery(userId ?? ''), enabled: enabled && !!userId, select })
}

/** The settings for a flow that needs them once, from the cache while fresh. */
export function readUserSettings(client: QueryClient, userId: string): Promise<UserSettingsAnswer> {
  return client.fetchQuery(userSettingsQuery(userId))
}

/** After a PUT to the person's settings, from any screen. */
export function invalidateUserSettings(client: QueryClient, userId: string | null | undefined): Promise<void> {
  if (!userId) return Promise.resolve()
  return client.invalidateQueries({ queryKey: userKeys.settings(userId) })
}

function stringMap(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  return Object.fromEntries(
    Object.entries(raw as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === 'string'),
  )
}

/** The saved model of each feature (`featureModels`), strings only. */
export const selectFeatureModels = (data: UserSettingsAnswer): Record<string, string> => stringMap(data.featureModels)

/** Whether a GitHub access token is stored (the answer holds it masked, never the value). */
export const selectGithubTokenSet = (data: UserSettingsAnswer): boolean =>
  typeof data.githubAccessToken === 'string' && data.githubAccessToken.length > 0
