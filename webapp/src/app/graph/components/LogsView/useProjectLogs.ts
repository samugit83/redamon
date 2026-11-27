'use client'

/**
 * The Logs tab's list (GET /api/projects/[id]/logs). Fetched on mount and on a project change,
 * polled every 10 s while any entry is still being written (so a run's end shows without a reload),
 * and aborted on unmount. A poll that fails keeps the last list on screen with the error beside it,
 * and keeps polling while something runs.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { errorMessage, fetchJson } from '@/lib/apiError'
import type { ProjectLogs } from '@/lib/logs/types'
import { isEntryLive, logsUrl } from './logsDisplay'

export const LOGS_POLL_MS = 10_000
const FAILED = 'Could not list the project logs'

interface Loaded {
  // Kept with the project it describes, so the render right after a project switch never shows
  // the previous project's logs.
  projectId: string
  logs: ProjectLogs | null
  error: string | null
  /** When the list was answered: the time filter measures from it. */
  fetchedAt: number
  /** Counts answers, so the next poll is armed after each one, failed ones included. */
  round: number
}

export interface ProjectLogsState {
  logs: ProjectLogs | null
  error: string | null
  loading: boolean
  fetchedAt: number
  refresh: () => Promise<void>
}

export function useProjectLogs(projectId: string | null): ProjectLogsState {
  const [loaded, setLoaded] = useState<Loaded | null>(null)
  const inFlight = useRef<AbortController | null>(null)

  const refresh = useCallback(async () => {
    inFlight.current?.abort()
    if (!projectId) return
    const ctrl = new AbortController()
    inFlight.current = ctrl
    try {
      const logs = await fetchJson<ProjectLogs>(logsUrl(projectId), { signal: ctrl.signal, cache: 'no-store' }, FAILED)
      if (ctrl.signal.aborted) return
      setLoaded((prev) => ({ projectId, logs, error: null, fetchedAt: Date.now(), round: (prev?.round ?? 0) + 1 }))
    } catch (err) {
      if (ctrl.signal.aborted) return
      setLoaded((prev) => ({
        projectId,
        logs: prev?.projectId === projectId ? prev.logs : null,
        error: errorMessage(err, FAILED),
        fetchedAt: prev?.projectId === projectId ? prev.fetchedAt : Date.now(),
        round: (prev?.round ?? 0) + 1,
      }))
    }
  }, [projectId])

  useEffect(() => {
    void refresh()
    return () => inFlight.current?.abort()
  }, [refresh])

  const mine = loaded && loaded.projectId === projectId ? loaded : null
  const live = mine?.logs?.entries.some(isEntryLive) ?? false
  const round = mine?.round ?? 0
  useEffect(() => {
    if (!live) return undefined
    const timer = setTimeout(() => { void refresh() }, LOGS_POLL_MS)
    return () => clearTimeout(timer)
  }, [live, round, refresh])

  return {
    logs: mine?.logs ?? null,
    error: mine?.error ?? null,
    loading: !mine,
    fetchedAt: mine?.fetchedAt ?? 0,
    refresh,
  }
}
