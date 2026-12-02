'use client'

import { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import { readScanStartError, scanStartNetworkError, type ScanStartError } from '@/lib/scanStartError'
import { formatApiError, readApiError, toApiError } from '@/lib/apiError'
import type { TrufflehogState, TrufflehogStatus } from '@/lib/recon-types'
import { useActionError, useScanPart } from './useScanStatus'

/**
 * Every TruffleHog run for a project, plus the profiles that define them.
 *
 * Replaces the project-level `useTrufflehogStatus`: runs are keyed by SOURCE and
 * several execute in parallel, so a single status can only ever describe one of
 * them and the rest would render as idle while their containers are up.
 *
 * The runs are the TruffleHog part of the project's shared scan status
 * (useScanStatus); the profiles are this hook's own read.
 */

export interface TrufflehogProfileSummary {
  id: string
  source: string
  label: string
  config: Record<string, unknown>
  validationErrors?: string[]
  missingCredentials?: { settingsKey: string; label: string }[]
}

interface UseTrufflehogRunsOptions {
  projectId: string | null
  enabled?: boolean
  /** The poll's pace while a scan works (useScanStatus); the idle pace is fixed. */
  pollingInterval?: number
}

interface UseTrufflehogRunsReturn {
  runs: TrufflehogState[]
  profiles: TrufflehogProfileSummary[]
  /** Run state by source, for rendering one row per profile. */
  bySource: Record<string, TrufflehogState | undefined>
  activeRuns: TrufflehogState[]
  isAnyRunning: boolean
  isLoading: boolean
  error: string | null
  /** Why the last run poll failed ("Secret Multiscanner status unavailable (code · HTTP n)"); null once one succeeds. */
  statusError: string | null
  /** Why the source list could not be read; the list on screen is then the last one that loaded. */
  profilesError: string | null
  startTrufflehog: (source: string) => Promise<TrufflehogState | null>
  stopTrufflehog: (source: string) => Promise<TrufflehogState | null>
  refetch: () => Promise<void>
  refetchProfiles: () => Promise<void>
  getLastStartError: () => ScanStartError | null
  /** Why the most recent stop failed ("reason (code · HTTP n)"), readable right after it resolves to null. */
  getLastActionError: () => string | null
}

const ACTIVE: TrufflehogStatus[] = ['running', 'starting', 'stopping']
const NO_RUNS: TrufflehogState[] = []

export function useTrufflehogRuns({
  projectId,
  enabled = true,
  pollingInterval,
}: UseTrufflehogRunsOptions): UseTrufflehogRunsReturn {
  // The runs on screen stay when a read fails: an orchestrator that did not answer
  // says nothing about whether they are still running.
  const scan = useScanPart(projectId, 'trufflehog', { enabled, pollingInterval })
  const { reread } = scan
  const runs = Array.isArray(scan.data?.runs) ? scan.data.runs : NO_RUNS
  const statusError = scan.statusError
  const [actionError, setActionError] = useActionError(projectId)
  const [profiles, setProfiles] = useState<TrufflehogProfileSummary[]>([])
  const [isLoading, setIsLoading] = useState(false)
  const [profilesError, setProfilesError] = useState<string | null>(null)

  const lastStartErrorRef = useRef<ScanStartError | null>(null)
  const lastActionErrorRef = useRef<string | null>(null)

  const fetchProfiles = useCallback(async () => {
    if (!projectId) return
    try {
      const response = await fetch(`/api/trufflehog/${projectId}/profiles`)
      if (!response.ok) throw await readApiError(response, 'Could not load the Secret Multiscanner sources')
      const data = await response.json()
      setProfiles(Array.isArray(data?.profiles) ? data.profiles : [])
      setProfilesError(null)
    } catch (err) {
      // A failed profile list must not blank the runs already on screen, nor
      // read as "no sources configured".
      setProfilesError(toApiError(err, 'Could not load the Secret Multiscanner sources').message)
    }
  }, [projectId])

  const startTrufflehog = useCallback(async (source: string): Promise<TrufflehogState | null> => {
    if (!projectId) return null
    setIsLoading(true)
    setActionError(null)
    lastStartErrorRef.current = null
    try {
      const response = await fetch(`/api/trufflehog/${projectId}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source }),
      })
      if (!response.ok) {
        // Carries the governor's structured limit payload so the caller can
        // offer the queue instead of just showing an error.
        lastStartErrorRef.current = await readScanStartError(response, 'Failed to start Secret Multiscanner scan')
        throw new Error(lastStartErrorRef.current.message)
      }
      const data = await response.json().catch(() => ({}))
      await reread()
      return data as TrufflehogState
    } catch (err) {
      const startErr = lastStartErrorRef.current ?? scanStartNetworkError(err, 'Failed to start Secret Multiscanner scan')
      lastStartErrorRef.current = startErr
      setActionError(formatApiError({
        reason: startErr.message, code: startErr.code, status: startErr.status ?? 0, upstreamStatus: startErr.upstreamStatus,
      }))
      return null
    } finally {
      setIsLoading(false)
    }
  }, [projectId, reread, setActionError])

  const stopTrufflehog = useCallback(async (source: string): Promise<TrufflehogState | null> => {
    if (!projectId) return null
    lastActionErrorRef.current = null
    try {
      const response = await fetch(
        `/api/trufflehog/${projectId}/${encodeURIComponent(source)}/stop`, { method: 'POST' },
      )
      if (!response.ok) throw await readApiError(response, 'Failed to stop Secret Multiscanner scan')
      const data = await response.json()
      await reread()
      return data as TrufflehogState
    } catch (err) {
      const message = toApiError(err, 'Failed to stop Secret Multiscanner scan').message
      lastActionErrorRef.current = message
      setActionError(message)
      return null
    }
  }, [projectId, reread, setActionError])

  const activeRuns = useMemo(() => runs.filter(r => ACTIVE.includes(r.status)), [runs])
  const isAnyRunning = activeRuns.length > 0

  useEffect(() => {
    if (!projectId || !enabled) return
    void fetchProfiles()
  }, [projectId, enabled, fetchProfiles])

  const bySource = useMemo(() => {
    const out: Record<string, TrufflehogState | undefined> = {}
    for (const run of runs) {
      if (run.source) out[run.source] = run
    }
    return out
  }, [runs])

  const getLastStartError = useCallback(() => lastStartErrorRef.current, [])
  const getLastActionError = useCallback(() => lastActionErrorRef.current, [])
  const error = actionError ?? statusError

  return useMemo(() => ({
    runs,
    profiles,
    bySource,
    activeRuns,
    isAnyRunning,
    isLoading,
    error,
    statusError,
    profilesError,
    startTrufflehog,
    stopTrufflehog,
    refetch: scan.refetch,
    refetchProfiles: fetchProfiles,
    getLastStartError,
    getLastActionError,
  }), [runs, profiles, bySource, activeRuns, isAnyRunning, isLoading, error, statusError, profilesError,
    startTrufflehog, stopTrufflehog, scan.refetch, fetchProfiles, getLastStartError, getLastActionError])
}
