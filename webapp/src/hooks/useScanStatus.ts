'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { hashKey, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { ApiError, fetchJson } from '@/lib/apiError'
import { LIVE_ACTIVE_POLL_MS, LIVE_IDLE_POLL_MS, projectKeys, queryClass } from '@/lib/queryKeys'
import {
  SCAN_STATUS_KINDS,
  SCAN_STATUS_UNAVAILABLE,
  anyScanWorking,
  endedState,
  keepLastKnown,
  patchScanPart,
  type ScanEndEvent,
  type ScanStatusAnswer,
  type ScanStatusData,
  type ScanStatusKind,
  type ScanStatusPart,
} from '@/lib/scanStatus'

/**
 * Every scanner's status for a project, one read shared by every component that shows one: the
 * graph toolbar and drawers, the project settings and its scan buttons. Live class: refetched when
 * the tab is shown again, polled every 5 s while a scan works and every 30 s otherwise, never while
 * the tab is hidden (React Query skips the interval of a hidden tab). The per-scanner hooks
 * (useReconStatus and its siblings) select their part of it.
 *
 * Written by: start/stop/pause/resume (their answer, then a re-read) and the end event of a scan's
 * log stream (`applyScanEnd`, no read).
 */

const READ_FAILED = 'Scan status unavailable'

async function readScanStatus({ queryKey, signal, client }: {
  queryKey: readonly unknown[]
  signal: AbortSignal
  client: QueryClient
}): Promise<ScanStatusAnswer> {
  const projectId = String(queryKey[1])
  const next = await fetchJson<ScanStatusAnswer>(
    `/api/projects/${encodeURIComponent(projectId)}/scan-status`, { signal, cache: 'no-store' }, READ_FAILED,
  )
  return keepLastKnown(client.getQueryData<ScanStatusAnswer>(queryKey), next)
}

// One function per pace, so a re-render hands React Query the same option.
const paces = new Map<number, (query: { state: { data: ScanStatusAnswer | undefined } }) => number>()
function pollPace(activeMs: number) {
  let pace = paces.get(activeMs)
  if (!pace) {
    pace = query => (query.state.data !== undefined && anyScanWorking(query.state.data) ? activeMs : LIVE_IDLE_POLL_MS)
    paces.set(activeMs, pace)
  }
  return pace
}

export interface UseScanStatusOptions<T> {
  enabled?: boolean
  /**
   * The pace while a scan works. Every reader of the project shares one read, and each answer
   * restarts every reader's timer, so the fastest pace among the mounted readers is the one polled.
   */
  activePollMs?: number
  select?: (answer: ScanStatusAnswer) => T
}

export function useScanStatus<T = ScanStatusAnswer>(projectId: string | null, options: UseScanStatusOptions<T> = {}) {
  const { enabled = true, activePollMs = LIVE_ACTIVE_POLL_MS, select } = options
  return useQuery({
    queryKey: projectKeys.scanStatus(projectId ?? ''),
    queryFn: readScanStatus,
    enabled: !!projectId && enabled,
    ...queryClass.live,
    refetchInterval: pollPace(activePollMs),
    select,
  })
}

/**
 * Write one scanner's state into the cached answer; nothing happens before the first read lands.
 * `cancelRead` drops a read in flight first: it left before the change and would undo it.
 */
export function setScanPart<K extends ScanStatusKind>(
  client: QueryClient,
  projectId: string,
  kind: K,
  update: (data: ScanStatusData<K>) => ScanStatusData<K>,
  { cancelRead = false }: { cancelRead?: boolean } = {},
): void {
  const queryKey = projectKeys.scanStatus(projectId)
  if (!client.getQueryData<ScanStatusAnswer>(queryKey)?.[kind]?.data) return
  if (cancelRead) void client.cancelQueries({ queryKey, exact: true })
  client.setQueryData<ScanStatusAnswer>(queryKey, prev => prev && patchScanPart(prev, kind, update))
}

/**
 * A scan's log stream said the scan ended: its state takes the end event's status at once, with no
 * read. `runKey` names the run of a run-keyed scanner (the partial recon run id, the TruffleHog source).
 */
export function applyScanEnd(
  client: QueryClient,
  projectId: string,
  kind: ScanStatusKind,
  event: ScanEndEvent,
  runKey?: string,
): void {
  if (!event?.status) return
  const cancelRead = { cancelRead: true }
  if (kind === 'partialRecon') {
    if (!runKey) return
    setScanPart(client, projectId, kind, list => ({
      ...list,
      runs: list.runs.map(run => (run.run_id === runKey ? endedState(run, event) : run)),
    }), cancelRead)
  } else if (kind === 'trufflehog') {
    if (!runKey) return
    setScanPart(client, projectId, kind, list => ({
      ...list,
      runs: list.runs.map(run => (run.source === runKey ? endedState(run, event) : run)),
    }), cancelRead)
  } else {
    setScanPart(client, projectId, kind, state => endedState(state, event), cancelRead)
  }
}

const SELECT = Object.fromEntries(
  SCAN_STATUS_KINDS.map(kind => [kind, (answer: ScanStatusAnswer) => answer[kind]]),
) as { [K in ScanStatusKind]: (answer: ScanStatusAnswer) => ScanStatusAnswer[K] }

/** "<scan> status unavailable (code · HTTP n)" for the part's own failure or the whole read's. */
function readErrorText(kind: ScanStatusKind, part: ScanStatusPart<unknown> | undefined, readError: unknown): string | null {
  if (readError) {
    const failed = readError instanceof ApiError ? readError : null
    return new ApiError({
      reason: SCAN_STATUS_UNAVAILABLE[kind],
      status: failed?.status ?? 0,
      code: failed?.code ?? 'network_error',
      upstreamStatus: failed?.upstreamStatus,
    }).message
  }
  const error = part?.error
  if (!error) return null
  return new ApiError({ reason: error.error, code: error.code, status: error.status, upstreamStatus: error.upstreamStatus }).message
}

export interface ScanPart<K extends ScanStatusKind> {
  /** The last known state, with a pending stop or pause shown over it; null before the first read. */
  data: ScanStatusData<K> | null
  /** Why the last read of this scanner failed; null once one succeeds. */
  statusError: string | null
  /** Read every scanner again now; nothing while a stop or pause is pending. */
  refetch: () => Promise<void>
  /** Show `status` until `endTransition`: reads meanwhile do not change what is shown. */
  beginTransition: (status: string) => void
  endTransition: () => void
  /** Write an action's answer into the cached state. */
  write: (update: (data: ScanStatusData<K>) => ScanStatusData<K>) => void
  /** Read every scanner again after an action, and wait for it. */
  reread: () => Promise<void>
}

/**
 * One scanner's part of the shared read, with what its hook needs for its actions. A stop or pause
 * can take seconds (Docker's freeze), so its optimistic status is held over the reads until the
 * request resolves: a read landing mid-freeze would revert the button.
 */
export function useScanPart<K extends ScanStatusKind>(
  projectId: string | null,
  kind: K,
  { enabled = true, pollingInterval }: { enabled?: boolean; pollingInterval?: number } = {},
): ScanPart<K> {
  const client = useQueryClient()
  const on = !!projectId && enabled
  const query = useScanStatus(projectId, { enabled: on, activePollMs: pollingInterval, select: SELECT[kind] })
  const part = on ? (query.data as ScanStatusPart<ScanStatusData<K>> | undefined) : undefined
  const statusError = on ? readErrorText(kind, part, query.error) : null

  const [pending, setPending] = useState<{ projectId: string | null; status: string } | null>(null)
  const pendingRef = useRef(false)
  const held = pending && pending.projectId === projectId ? pending.status : null
  const known = part?.data ?? null
  const data = useMemo(
    () => (held && known ? { ...known, status: held } as ScanStatusData<K> : known),
    [held, known],
  )

  const { refetch: refetchQuery } = query
  const refetch = useCallback(async () => {
    if (!on || pendingRef.current) return
    await refetchQuery()
  }, [on, refetchQuery])

  const beginTransition = useCallback((status: string) => {
    pendingRef.current = true
    setPending({ projectId, status })
  }, [projectId])
  const endTransition = useCallback(() => {
    pendingRef.current = false
    setPending(null)
  }, [])

  const write = useCallback((update: (data: ScanStatusData<K>) => ScanStatusData<K>) => {
    if (projectId) setScanPart(client, projectId, kind, update)
  }, [client, projectId, kind])

  const reread = useCallback(async () => {
    if (projectId) await client.invalidateQueries({ queryKey: projectKeys.scanStatus(projectId) })
  }, [client, projectId])

  return { data, statusError, refetch, beginTransition, endTransition, write, reread }
}

/**
 * An action's failure, shown until the next successful status read of the project, as the hooks
 * did when one state held both: the reason stays readable right after the call, and a later read
 * that worked clears it. Cleared too by `set(null)`, when the next action starts.
 */
export function useActionError(projectId: string | null): [string | null, (message: string | null) => void] {
  const client = useQueryClient()
  const [error, setError] = useState<{ projectId: string | null; message: string } | null>(null)
  const message = error && error.projectId === projectId ? error.message : null

  useEffect(() => {
    if (!message || !projectId) return
    const hash = hashKey(projectKeys.scanStatus(projectId))
    return client.getQueryCache().subscribe(event => {
      if (event.type === 'updated' && event.query.queryHash === hash
        && event.action.type === 'success' && !event.action.manual) {
        setError(null)
      }
    })
  }, [client, projectId, message])

  const set = useCallback((next: string | null) => {
    setError(next === null ? null : { projectId, message: next })
  }, [projectId])
  return [message, set]
}
