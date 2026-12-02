'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReconState } from '@/lib/recon-types'
import { readScanStartError, scanStartNetworkError, type ScanStartError, type ScanStartLimit } from '@/lib/scanStartError'
import { formatApiError, readApiError, toApiError } from '@/lib/apiError'
import { useActionError, useScanPart } from './useScanStatus'

interface UseReconStatusOptions {
  projectId: string | null
  enabled?: boolean
  /** The poll's pace while a scan works (useScanStatus); the idle pace is fixed. */
  pollingInterval?: number
  /** Called with the reason when a start fails. */
  onError?: (error: string) => void
}

// Memory governor (Part 5): structured limit info from a rejected start.
// Kept as re-exports for backwards compatibility; the canonical shape now lives
// in @/lib/scanStartError and carries the HTTP `status` too (Scan Queue Phase 0.2).
export type ReconStartLimit = ScanStartLimit
export type ReconStartError = ScanStartError

/**
 * Scan Timeline: what happens to the graph this scan is about to rebuild.
 *   'new'       keep it as a saved previous version (frozen before the scan starts)
 *   'overwrite' discard it, no snapshot kept
 */
export type ScanMode = 'new' | 'overwrite'

interface UseReconStatusReturn {
  state: ReconState | null
  isLoading: boolean
  error: string | null
  refetch: () => Promise<void>
  startRecon: (mode?: ScanMode) => Promise<ReconState | null>
  stopRecon: () => Promise<ReconState | null>
  pauseRecon: () => Promise<ReconState | null>
  resumeRecon: () => Promise<ReconState | null>
  // Synchronously-readable detail of the most recent failed startRecon(), for a
  // tailored limit modal (read right after startRecon() resolves to null).
  getLastStartError: () => ReconStartError | null
  // The same for the most recent failed resumeRecon(): a resume outside the RoE
  // time window is refused (403) and the scan stays paused.
  getLastResumeError: () => string | null
}

/** The text of a failed start, with the code and status that say why. */
function startErrorText(err: ScanStartError): string {
  return formatApiError({ reason: err.message, code: err.code, status: err.status ?? 0, upstreamStatus: err.upstreamStatus })
}

/** The full recon's part of the project's shared scan status (useScanStatus), and its actions. */
export function useReconStatus({
  projectId,
  enabled = true,
  pollingInterval,
  onError,
}: UseReconStatusOptions): UseReconStatusReturn {
  const scan = useScanPart(projectId, 'recon', { enabled, pollingInterval })
  const { write, reread, beginTransition, endTransition } = scan
  const [actionError, setActionError] = useActionError(projectId)
  const [isLoading, setIsLoading] = useState(false)
  const lastStartErrorRef = useRef<ReconStartError | null>(null)
  const lastResumeErrorRef = useRef<string | null>(null)

  const onErrorRef = useRef(onError)
  useEffect(() => {
    onErrorRef.current = onError
  }, [onError])

  /** An action's answer is the recon's state: shown at once, then every scanner is read again. */
  const settle = useCallback((data: ReconState) => {
    write(() => data)
    void reread()
  }, [write, reread])

  const startRecon = useCallback(async (mode: ScanMode = 'new'): Promise<ReconState | null> => {
    if (!projectId) return null

    setIsLoading(true)
    setActionError(null)
    lastStartErrorRef.current = null

    try {
      const response = await fetch(`/api/recon/${projectId}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      })

      if (!response.ok) {
        // Capture structured limit info (Part 5), the HTTP status and the code
        // before throwing, so the caller can show a tailored modal and classify
        // the failure as temporary (queueable) or permanent.
        lastStartErrorRef.current = await readScanStartError(response, 'Failed to start recon')
        throw new Error(lastStartErrorRef.current.message)
      }

      const data: ReconState = await response.json()
      settle(data)
      return data

    } catch (err) {
      if (!lastStartErrorRef.current) lastStartErrorRef.current = scanStartNetworkError(err, 'Failed to start recon')
      const errorMessage = startErrorText(lastStartErrorRef.current)
      setActionError(errorMessage)
      onErrorRef.current?.(errorMessage)
      return null

    } finally {
      setIsLoading(false)
    }
  }, [projectId, settle, setActionError])

  const getLastStartError = useCallback(() => lastStartErrorRef.current, [])
  const getLastResumeError = useCallback(() => lastResumeErrorRef.current, [])

  /** Stop and pause hold their optimistic status until the request resolves (Docker's freeze). */
  const transition = useCallback(async (action: 'stop' | 'pause', shown: string, failure: string): Promise<ReconState | null> => {
    if (!projectId) return null

    setIsLoading(true)
    beginTransition(shown)

    try {
      const response = await fetch(`/api/recon/${projectId}/${action}`, {
        method: 'POST',
      })

      if (!response.ok) throw await readApiError(response, failure)

      const data: ReconState = await response.json()
      settle(data)
      return data

    } catch (err) {
      setActionError(toApiError(err, failure).message)
      return null

    } finally {
      endTransition()
      setIsLoading(false)
    }
  }, [projectId, beginTransition, endTransition, settle, setActionError])

  const stopRecon = useCallback(() => transition('stop', 'stopping', 'Failed to stop recon'), [transition])
  const pauseRecon = useCallback(() => transition('pause', 'pausing', 'Failed to pause recon'), [transition])

  const resumeRecon = useCallback(async (): Promise<ReconState | null> => {
    if (!projectId) return null

    setIsLoading(true)
    lastResumeErrorRef.current = null

    try {
      const response = await fetch(`/api/recon/${projectId}/resume`, {
        method: 'POST',
      })

      if (!response.ok) throw await readApiError(response, 'Failed to resume recon')

      const data: ReconState = await response.json()
      settle(data)
      return data

    } catch (err) {
      const errorMessage = toApiError(err, 'Failed to resume recon').message
      lastResumeErrorRef.current = errorMessage
      setActionError(errorMessage)
      return null

    } finally {
      setIsLoading(false)
    }
  }, [projectId, settle, setActionError])

  const error = actionError ?? scan.statusError
  return useMemo(() => ({
    state: scan.data,
    isLoading,
    error,
    refetch: scan.refetch,
    startRecon,
    stopRecon,
    pauseRecon,
    resumeRecon,
    getLastStartError,
    getLastResumeError,
  }), [scan.data, isLoading, error, scan.refetch, startRecon, stopRecon, pauseRecon, resumeRecon, getLastStartError, getLastResumeError])
}

export default useReconStatus
