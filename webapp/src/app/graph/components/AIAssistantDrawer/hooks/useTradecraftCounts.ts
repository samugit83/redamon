import { useEffect, useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { projectKeys, queryClass } from '@/lib/queryKeys'
import { useTradecraftCountsChanged } from '@/lib/tradecraft/useTradecraftCountsChanged'
import type { ActiveCounts } from '@/lib/tradecraft/activeCounts'
import type { ProjectTradecraftView } from '@/lib/tradecraft/projectView'
import { librarianWarning } from '@/components/projects/ProjectForm/sections/TradecraftResourcesAccordion'

export interface TradecraftCountsState {
  /** True once the project's Tradecraft view loaded (it answers true for every account); false hides the badge and keeps the menu's old name. */
  v2: boolean
  counts: ActiveCounts | null
  /** The badge tooltip's librarian warning (Q10), '' when there is none. */
  librarianWarning?: string
}

const NOT_LOADED: TradecraftCountsState = { v2: false, counts: null }

/**
 * The counts of the chat's top-bar badge (§3.4): what the next message will use, for the person
 * chatting, from the accordion route (which counts by the agent's rules). One query per project
 * (`projectKeys.tradecraft`), read again when a window saves the project's switches
 * (TRADECRAFT_COUNTS_CHANNEL) and when `reloadKey` changes after it first had a value (the drawer
 * read the project again). Its first value is the drawer's first read of the project, which used to
 * read the counts a second time on every first open. A failed read keeps the last numbers.
 */
export function useTradecraftCounts(projectId: string | null | undefined, reloadKey?: unknown): TradecraftCountsState {
  const queryClient = useQueryClient()
  const { data } = useQuery({
    queryKey: projectKeys.tradecraft(projectId ?? ''),
    queryFn: ({ signal }) => fetchJson<ProjectTradecraftView>(
      `/api/projects/${encodeURIComponent(projectId ?? '')}/tradecraft`, { signal }, "Couldn't read the project's counts"),
    enabled: !!projectId,
    ...queryClass.project,
  })

  useTradecraftCountsChanged(projectId ?? null, () => {
    if (projectId) void queryClient.invalidateQueries({ queryKey: projectKeys.tradecraft(projectId), exact: true })
  })

  // A project switch starts over: the new project's first reloadKey is its first read, not a reload.
  const [seen, setSeen] = useState({ projectId, reloadKey })
  const reloaded = seen.projectId === projectId && seen.reloadKey != null && seen.reloadKey !== reloadKey
  if (seen.projectId !== projectId || seen.reloadKey !== reloadKey) setSeen({ projectId, reloadKey })
  const [reloads, setReloads] = useState(0)
  if (reloaded) setReloads(n => n + 1)
  useEffect(() => {
    if (reloads === 0 || !projectId) return
    void queryClient.invalidateQueries({ queryKey: projectKeys.tradecraft(projectId), exact: true })
  }, [reloads, projectId, queryClient])

  return useMemo(() => (
    data
      ? { v2: data.v2, counts: data.v2 ? data.counts : null, librarianWarning: data.v2 ? librarianWarning(data) : '' }
      : NOT_LOADED
  ), [data])
}
