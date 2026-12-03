import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useRef } from 'react'
import { GraphData } from '../types'
import { fetchJson, readApiError, toApiError } from '@/lib/apiError'

const GRAPH_LOAD_FAILED = 'Failed to fetch graph data'

// Store last ETag and data outside component to survive re-renders
const etagStore = new Map<string, { etag: string; data: GraphData }>()


async function fetchGraphData(projectId: string, fresh = false): Promise<GraphData> {
  const stored = etagStore.get(projectId)
  const headers: Record<string, string> = {}
  // The map is what /graph is for: ahead of the page's pollers when the browser queues requests.
  const fetchOpts: RequestInit = { headers, priority: 'high' }

  if (fresh) {
    // Bypass server in-memory cache (?fresh=1) and client ETag store.
    // Browser cache is already handled via Cache-Control: no-cache.
    etagStore.delete(projectId)
  } else if (stored?.etag) {
    headers['If-None-Match'] = `"${stored.etag}"`
  }

  const url = `/api/graph?projectId=${projectId}${fresh ? '&fresh=1' : ''}`
  let response: Response
  try {
    response = await fetch(url, fetchOpts)
  } catch (err) {
    throw toApiError(err, GRAPH_LOAD_FAILED)
  }

  // 304 Not Modified -- return previous data, skip JSON parse entirely
  if (response.status === 304) {
    if (stored?.data) return stored.data
    // Fallback: shouldn't happen, but refetch without ETag
    return fetchJson<GraphData>(`/api/graph?projectId=${projectId}`, undefined, GRAPH_LOAD_FAILED)
  }

  if (!response.ok) {
    throw await readApiError(response, GRAPH_LOAD_FAILED)
  }

  // Extract ETag from response
  const newEtag = response.headers.get('etag')?.replace(/"/g, '') || ''

  const data: GraphData = await response.json()

  // Store for next conditional request
  if (newEtag) {
    etagStore.set(projectId, { etag: newEtag, data })
  }

  return data
}

/**
 * Scan Timeline: render a PAST version from its stored snapshot. Same
 * `{nodes, links}` shape as the live payload, so every downstream consumer
 * (canvas, clustering, node/link tables) is unchanged. Immutable, so no ETag
 * negotiation is needed - react-query's cache is enough.
 */
async function fetchVersionGraphData(projectId: string, versionId: string): Promise<GraphData> {
  return fetchJson<GraphData>(`/api/projects/${projectId}/versions/${versionId}/graph`, undefined,
    'Failed to fetch version graph data')
}

function isRefusal(err: unknown): boolean {
  const status = (err as { status?: unknown } | null)?.status
  return typeof status === 'number' && status >= 400 && status < 500
}

/**
 * @param versionId when set (and not the current version), the graph is read from
 * that version's stored snapshot instead of the live graph.
 * @param enabled when false the graph is never fetched - not on mount, not on an
 * SSE-driven refetch, not via refetchFresh. This is what the "Render off" switch
 * buys: on a huge project the /api/graph read is the expensive part, so it has
 * to be suppressed at the source rather than merely left undrawn.
 * @param provisional the id is the URL's, read before ProjectProvider has reconciled whom the
 * person acts as. An admin whose remembered act-as pick outlived its cookie sends that read as
 * themself, and it is refused (404); the provider then holds the same id, so the key does not
 * change, and a 4xx is never retried (retryRead). A read refused while provisional is asked once
 * more when the id stops being provisional.
 */
export function useGraphData(
  projectId: string | null,
  versionId?: string | null,
  enabled = true,
  { provisional = false }: { provisional?: boolean } = {},
) {
  const queryClient = useQueryClient()
  const isPastVersion = !!versionId
  const refusedProvisionalRef = useRef<string | null>(null)

  // No timer-based polling. Refetches are driven by events (SSE log activity from
  // full/partial recon, agent tool-completion websockets, pipeline completion).
  const query = useQuery({
    queryKey: isPastVersion ? ['graph', projectId, versionId] : ['graph', projectId],
    queryFn: async () => {
      // A read under the reconciled identity answers for itself.
      if (!provisional) refusedProvisionalRef.current = null
      try {
        return await (isPastVersion
          ? fetchVersionGraphData(projectId!, versionId!)
          : fetchGraphData(projectId!))
      } catch (err) {
        if (provisional && isRefusal(err)) refusedProvisionalRef.current = projectId
        throw err
      }
    },
    enabled: !!projectId && enabled,
    refetchInterval: false,
    // A past version is immutable - never re-fetch it.
    staleTime: isPastVersion ? Infinity : 30000,
    // The live graph is asked again on every mount, behind the map already cached: a scan, an
    // agent or MCP may have written it while /graph was closed. A tab shown again asks once stale.
    refetchOnMount: isPastVersion ? true : 'always',
    refetchOnWindowFocus: !isPastVersion,
    // Only re-render the component when data or error actually change
    notifyOnChangeProps: ['data', 'error', 'isLoading'],
  })

  // Bypass all three cache layers (browser, server, client ETag) and
  // update react-query cache directly. Used after pipeline completion.
  // A past version has nothing to refresh.
  const refetchFresh = useCallback(async () => {
    if (!projectId || isPastVersion || !enabled) return
    const data = await fetchGraphData(projectId, true)
    // A read the query started before this one (a mount, a log event) may answer after it, with
    // the graph from before: it is dropped, so it cannot replace the fresh one.
    await queryClient.cancelQueries({ queryKey: ['graph', projectId], exact: true })
    queryClient.setQueryData(['graph', projectId], data)
  }, [projectId, isPastVersion, enabled, queryClient])

  // react-query still honours an explicit refetch() on a disabled query, so the
  // event-driven refresh path (recon SSE, agent tool completion) needs the same
  // guard as the initial fetch. Callers only fire and forget, so a no-op is enough.
  const { refetch: queryRefetch } = query
  const refetch = useCallback(async () => {
    if (!enabled) return
    await queryRefetch()
  }, [enabled, queryRefetch])

  // Also when the provisional read was still out as the id settled: its refusal lands after.
  const { error } = query
  useEffect(() => {
    if (provisional || !projectId || !enabled || !error) return
    if (refusedProvisionalRef.current !== projectId) return
    refusedProvisionalRef.current = null
    void queryRefetch()
  }, [provisional, projectId, enabled, error, queryRefetch])

  return { ...query, refetch, refetchFresh }
}
