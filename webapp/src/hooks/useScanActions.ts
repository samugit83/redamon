'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { readScanStartError, scanStartNetworkError, type ScanStartError } from '@/lib/scanStartError'
import type { ScanStatusData } from '@/lib/scanStatus'
import { useActionError, useScanPart } from './useScanStatus'

/** A project-level scanner with start, stop, pause and resume: GVM, GitHub Hunt, Supply-Chain. */
export type SingleScanKind = 'gvm' | 'githubHunt' | 'supplyChain'

export interface SingleScanSpec<K extends SingleScanKind> {
  kind: K
  /** The scanner's segment under /api. */
  segment: string
  startFailed: string
  stopFailed: string
  pauseFailed: string
  resumeFailed: string
  /** A failed start throws its ApiError (Scan Queue Phase 0.3) instead of resolving to null. */
  startThrows: boolean
}

export interface SingleScanOptions {
  projectId: string | null
  enabled?: boolean
  /** The poll's pace while a scan works (useScanStatus); the idle pace is fixed. */
  pollingInterval?: number
  /** Called with the reason when a start fails. */
  onError?: (error: string) => void
}

export interface SingleScanControls<S> {
  state: S | null
  isLoading: boolean
  /** The last failure: of a status read, or of an action until the next read that works. */
  error: string | null
  refetch: () => Promise<void>
  start: () => Promise<S | null>
  stop: () => Promise<S | null>
  pause: () => Promise<S | null>
  resume: () => Promise<S | null>
  getLastStartError: () => ScanStartError | null
  /** Why the last status read failed ("<scan> status unavailable (code · HTTP n)"); null once one succeeds. */
  statusError: string | null
  /** Why the last start failed, with its code and status; null once a start begins. */
  startError: string | null
  /**
   * Why the most recent stop/pause/resume failed ("reason (code · HTTP n)"), readable right after
   * the call resolves to null; `error` only lands on the next render.
   */
  getLastActionError: () => string | null
}

/**
 * One scanner's part of the project's shared scan status (useScanStatus), and its actions. An
 * action's answer is the scanner's state: it is shown at once, then every scanner is read again.
 */
export function useSingleScan<K extends SingleScanKind>(
  spec: SingleScanSpec<K>,
  { projectId, enabled = true, pollingInterval, onError }: SingleScanOptions,
): SingleScanControls<ScanStatusData<K>> {
  type S = ScanStatusData<K>
  const { kind, segment, startFailed, stopFailed, pauseFailed, resumeFailed, startThrows } = spec
  const scan = useScanPart(projectId, kind, { enabled, pollingInterval })
  const { write, reread, beginTransition, endTransition } = scan
  const [actionError, setActionError] = useActionError(projectId)
  const [isLoading, setIsLoading] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const lastStartErrorRef = useRef<ScanStartError | null>(null)
  const lastActionErrorRef = useRef<string | null>(null)

  const onErrorRef = useRef(onError)
  useEffect(() => {
    onErrorRef.current = onError
  }, [onError])

  const settle = useCallback((data: S) => {
    write(() => data)
    void reread()
  }, [write, reread])

  const start = useCallback(async (): Promise<S | null> => {
    if (!projectId) return null

    setIsLoading(true)
    setActionError(null)
    setStartError(null)
    lastStartErrorRef.current = null

    try {
      const response = await fetch(`/api/${segment}/${projectId}/start`, {
        method: 'POST',
      })

      if (!response.ok) {
        // Capture limit + HTTP status so the caller can read getLastStartError()
        // and show a tailored modal (Scan Queue Phase 0.2).
        lastStartErrorRef.current = await readScanStartError(response, startFailed)
        throw new Error(lastStartErrorRef.current.message)
      }

      const data: S = await response.json()
      settle(data)
      return data

    } catch (err) {
      const startErr = lastStartErrorRef.current ?? scanStartNetworkError(err, startFailed)
      lastStartErrorRef.current = startErr
      const failure = new ApiError({
        reason: startErr.message, code: startErr.code, status: startErr.status ?? 0, upstreamStatus: startErr.upstreamStatus,
      })
      setActionError(failure.message)
      setStartError(failure.message)
      onErrorRef.current?.(failure.message)
      if (startThrows) throw failure
      return null

    } finally {
      setIsLoading(false)
    }
  }, [projectId, segment, startFailed, startThrows, settle, setActionError])

  const getLastStartError = useCallback(() => lastStartErrorRef.current, [])
  const getLastActionError = useCallback(() => lastActionErrorRef.current, [])

  /**
   * Stop and pause show their optimistic status until the request resolves: Docker's freeze can
   * take several seconds, and a read landing meanwhile would revert the button.
   */
  const act = useCallback(async (action: 'stop' | 'pause' | 'resume', failed: string, shown?: string): Promise<S | null> => {
    if (!projectId) return null

    setIsLoading(true)
    lastActionErrorRef.current = null
    if (shown) beginTransition(shown)

    try {
      const response = await fetch(`/api/${segment}/${projectId}/${action}`, {
        method: 'POST',
      })

      if (!response.ok) throw await readApiError(response, failed)

      const data: S = await response.json()
      settle(data)
      return data

    } catch (err) {
      const errorMessage = toApiError(err, failed).message
      lastActionErrorRef.current = errorMessage
      setActionError(errorMessage)
      return null

    } finally {
      if (shown) endTransition()
      setIsLoading(false)
    }
  }, [projectId, segment, beginTransition, endTransition, settle, setActionError])

  const stop = useCallback(() => act('stop', stopFailed, 'stopping'), [act, stopFailed])
  const pause = useCallback(() => act('pause', pauseFailed, 'pausing'), [act, pauseFailed])
  const resume = useCallback(() => act('resume', resumeFailed), [act, resumeFailed])

  const error = actionError ?? scan.statusError
  return useMemo(() => ({
    state: scan.data,
    isLoading,
    error,
    refetch: scan.refetch,
    start,
    stop,
    pause,
    resume,
    getLastStartError,
    statusError: scan.statusError,
    startError,
    getLastActionError,
  }), [scan.data, isLoading, error, scan.refetch, start, stop, pause, resume, getLastStartError, scan.statusError, startError, getLastActionError])
}
