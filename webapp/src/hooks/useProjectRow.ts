'use client'

import { queryOptions, useQuery, type QueryClient } from '@tanstack/react-query'
import type { FullProject } from '@/hooks/useProjects'
import type { MyAccess } from '@/lib/authz/projectAccess'
import type { ScopeGroup } from '@/lib/scopeGroups'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { readRetryingNoAnswer } from '@/lib/noAnswerRetry'
import { versionOf } from '@/lib/projectVersion'
import { projectKeys, queryClass } from '@/lib/queryKeys'

/**
 * The project row as GET /api/projects/[id] answers it, read once per page and shared by every
 * reader (P2-2): ProjectProvider's summary, the settings page and its form, the partial-recon and
 * Other Scans modals, the graph page's RoE view. Every same-tab write reaches it through
 * announceProjectWrite (useProjectWriteSync); a write from elsewhere (MCP, another tab, a
 * collaborator) is read after 60 s, at the next mount, navigation or return to the tab.
 */
export type ProjectRow = FullProject & {
  /** RBAC_SHARING_ENABLED on: the person's own access; absent with the switch off. */
  myAccess?: MyAccess | null
  /** The scope groups the server derives from the scope columns. */
  scopeGroups?: ScopeGroup[]
}

/** Every project row: what a write that may have changed any of them invalidates. */
export const projectRowFamily = [projectKeys.row('')[0]] as const

/** The reason a failed read carries when the server gave none; a reader may say it in its own words. */
export const PROJECT_READ_FAILED = 'Failed to fetch project'

function versionTime(row: { updatedAt?: unknown } | undefined): number {
  return Date.parse(versionOf(row?.updatedAt) ?? '')
}

/**
 * One read of the row. It is tried again while it gets no answer (a Docker host's network change
 * aborts every request in flight), never after an answer. A read that left before a write the cache
 * already holds answers an older row: the cached one is kept, so a slow read never rolls the
 * header's version or the form back under a save made meanwhile.
 */
async function readProjectRow(projectId: string, signal: AbortSignal, client: QueryClient): Promise<ProjectRow> {
  let read
  try {
    read = await readRetryingNoAnswer<ProjectRow>(`/api/projects/${encodeURIComponent(projectId)}`, { signal })
  } catch (err) {
    throw toApiError(err, PROJECT_READ_FAILED)
  }
  if (!read.res.ok) throw await readApiError(read.res, PROJECT_READ_FAILED)
  const row = read.body
  if (!row || typeof row !== 'object') throw new ApiError({ reason: PROJECT_READ_FAILED, status: read.res.status, code: 'invalid_json' })
  const held = client.getQueryData<ProjectRow>(projectKeys.row(projectId))
  return held && versionTime(row) < versionTime(held) ? held : row
}

export function projectRowQuery(projectId: string) {
  return queryOptions({
    queryKey: projectKeys.row(projectId),
    queryFn: ({ signal, client }) => readProjectRow(projectId, signal, client),
    ...queryClass.project,
    // The read retries a missing answer itself; an answer, a 5xx included, is the server's to report.
    retry: false,
    // The app's default is off. This row is written by other people and agents, and the header's
    // safety badges and the graph header's save version come from it: back to the tab after 60 s,
    // it is read again.
    refetchOnWindowFocus: true,
  })
}

/** Read the row now, whatever the cache holds (a 409's reload, a skills event): every reader gets it. */
export function fetchProjectRow(client: QueryClient, projectId: string): Promise<ProjectRow> {
  return client.fetchQuery({ ...projectRowQuery(projectId), staleTime: 0 })
}

export interface ProjectRowOptions {
  /** False holds the read back; the cached row is still served, and follows every write. */
  enabled?: boolean
  /**
   * Read the row on mount even when the cached one is fresh. The settings form opens on the cached
   * row at once and rebases onto the server's when it is newer.
   */
  recheck?: boolean
}

/** `projectId`'s row; null reads nothing. */
export function useProjectRow(projectId: string | null | undefined, { enabled = true, recheck = false }: ProjectRowOptions = {}) {
  return useQuery({
    ...projectRowQuery(projectId ?? ''),
    enabled: !!projectId && enabled,
    ...(recheck ? { refetchOnMount: 'always' as const } : {}),
  })
}
