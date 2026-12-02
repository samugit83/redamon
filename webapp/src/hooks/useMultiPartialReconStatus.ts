'use client'

import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import type { PartialReconState, PartialReconStatus, PartialReconParams } from '@/lib/recon-types'
import { readScanStartError, scanStartNetworkError, type ScanStartError } from '@/lib/scanStartError'
import { formatApiError, readApiError, toApiError } from '@/lib/apiError'
import { useActionError, useScanPart } from './useScanStatus'

interface UseMultiPartialReconStatusOptions {
  projectId: string | null
  enabled?: boolean
  /** The poll's pace while a scan works (useScanStatus); the idle pace is fixed. */
  pollingInterval?: number
  /** Called with an empty run id and the reason when a start fails. */
  onRunError?: (runId: string, error: string) => void
}

interface UseMultiPartialReconStatusReturn {
  runs: PartialReconState[]
  activeRuns: PartialReconState[]
  isAnyRunning: boolean
  isLoading: boolean
  error: string | null
  startPartialRecon: (params: PartialReconParams) => Promise<PartialReconState | null>
  stopPartialRecon: (runId: string) => Promise<PartialReconState | null>
  refetch: () => Promise<void>
  getLastStartError: () => ScanStartError | null
}

const NO_RUNS: PartialReconState[] = []

/** The partial recon runs in the project's shared scan status (useScanStatus), and their actions. */
export function useMultiPartialReconStatus({
  projectId,
  enabled = true,
  pollingInterval,
  onRunError,
}: UseMultiPartialReconStatusOptions): UseMultiPartialReconStatusReturn {
  const scan = useScanPart(projectId, 'partialRecon', { enabled, pollingInterval })
  const { write, reread } = scan
  const runs = scan.data?.runs ?? NO_RUNS
  const [actionError, setActionError] = useActionError(projectId)
  const [isLoading, setIsLoading] = useState(false)

  const lastStartErrorRef = useRef<ScanStartError | null>(null)
  const onRunErrorRef = useRef(onRunError)

  useEffect(() => {
    onRunErrorRef.current = onRunError
  }, [onRunError])

  const startPartialRecon = useCallback(async (params: PartialReconParams): Promise<PartialReconState | null> => {
    if (!projectId) return null

    setIsLoading(true)
    setActionError(null)
    lastStartErrorRef.current = null

    try {
      const response = await fetch(`/api/recon/${projectId}/partial`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(params),
      })

      if (!response.ok) {
        lastStartErrorRef.current = await readScanStartError(response, 'Failed to start partial recon')
        throw new Error(lastStartErrorRef.current.message)
      }

      const data: PartialReconState = await response.json()
      // Listed at once, then every scanner is read again.
      write(list => ({ ...list, runs: [...list.runs, data] }))
      void reread()
      return data

    } catch (err) {
      if (!lastStartErrorRef.current) lastStartErrorRef.current = scanStartNetworkError(err, 'Failed to start partial recon')
      const last = lastStartErrorRef.current
      const errorMessage = formatApiError({ reason: last.message, code: last.code, status: last.status ?? 0, upstreamStatus: last.upstreamStatus })
      setActionError(errorMessage)
      onRunErrorRef.current?.('', errorMessage)
      return null

    } finally {
      setIsLoading(false)
    }
  }, [projectId, write, reread, setActionError])

  const getLastStartError = useCallback(() => lastStartErrorRef.current, [])

  const stopPartialRecon = useCallback(async (runId: string): Promise<PartialReconState | null> => {
    if (!projectId) return null

    write(list => ({
      ...list,
      runs: list.runs.map(r => (r.run_id === runId ? { ...r, status: 'stopping' as PartialReconStatus } : r)),
    }))

    try {
      const response = await fetch(`/api/recon/${projectId}/partial/${runId}/stop`, {
        method: 'POST',
      })

      if (!response.ok) throw await readApiError(response, 'Failed to stop partial recon')

      const data: PartialReconState = await response.json()
      write(list => ({
        ...list,
        // The run drains its graph writes and applies the mute rules first, so it stays
        // listed as stopping until a read finds it gone.
        runs: data.status === 'stopping'
          ? list.runs.map(r => (r.run_id === runId ? { ...r, ...data } : r))
          : list.runs.filter(r => r.run_id !== runId),
      }))
      void reread()
      return data

    } catch (err) {
      const errorMessage = toApiError(err, 'Failed to stop partial recon').message
      // The read reverts the optimistic `stopping`; the stop's reason is set after it, since a
      // read that works clears an action's error.
      await reread()
      setActionError(errorMessage)
      return null
    }
  }, [projectId, write, reread, setActionError])

  const activeRuns = useMemo(
    () => runs.filter(r => r.status === 'running' || r.status === 'starting' || r.status === 'stopping'),
    [runs]
  )

  const isAnyRunning = useMemo(
    () => runs.some(r => r.status === 'running' || r.status === 'starting'),
    [runs]
  )

  const error = actionError ?? scan.statusError
  return useMemo(() => ({
    runs,
    activeRuns,
    isAnyRunning,
    isLoading,
    error,
    startPartialRecon,
    stopPartialRecon,
    refetch: scan.refetch,
    getLastStartError,
  }), [runs, activeRuns, isAnyRunning, isLoading, error, startPartialRecon, stopPartialRecon, scan.refetch, getLastStartError])
}

export default useMultiPartialReconStatus
