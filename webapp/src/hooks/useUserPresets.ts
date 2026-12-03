'use client'

import { useQuery, type QueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'

/**
 * The person's own recon presets, GET /api/presets?userId= (the list, without each preset's
 * settings). The preset drawer and the Recon Presets window read one query per person instead of
 * one read per opening (PROJ-6). A preset saved or generated invalidates it (`presetsChanged`); a
 * delete takes the row out (`presetRemoved`).
 */
export const PRESETS_READ_FAILED = 'Failed to load presets'

export function useUserPresets<T extends { id: string }>(userId: string | null | undefined, { enabled = true }: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: userKeys.presets(userId ?? ''),
    queryFn: ({ signal }) => fetchJson<T[]>(`/api/presets?userId=${userId}`, { signal }, PRESETS_READ_FAILED),
    enabled: enabled && !!userId,
    ...queryClass.slow,
  })
}

/** After a preset was saved or generated: the list is read again where it is on screen. */
export function presetsChanged(client: QueryClient, userId: string | null | undefined): Promise<void> {
  if (!userId) return Promise.resolve()
  return client.invalidateQueries({ queryKey: userKeys.presets(userId) })
}

/** After a delete the server confirmed: the row leaves every list at once. */
export function presetRemoved(client: QueryClient, userId: string, presetId: string): void {
  client.setQueryData<Array<{ id: string }>>(userKeys.presets(userId), (list) => list?.filter((p) => p.id !== presetId))
}
