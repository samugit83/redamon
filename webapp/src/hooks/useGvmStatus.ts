'use client'

import { useMemo } from 'react'
import type { GvmState } from '@/lib/recon-types'
import type { ScanStartError } from '@/lib/scanStartError'
import { useSingleScan, type SingleScanOptions, type SingleScanSpec } from './useScanActions'

type UseGvmStatusOptions = SingleScanOptions

interface UseGvmStatusReturn {
  state: GvmState | null
  isLoading: boolean
  error: string | null
  refetch: () => Promise<void>
  startGvm: () => Promise<GvmState | null>
  stopGvm: () => Promise<GvmState | null>
  pauseGvm: () => Promise<GvmState | null>
  resumeGvm: () => Promise<GvmState | null>
  getLastStartError: () => ScanStartError | null
  /** Why the last status poll failed ("<scan> status unavailable (code · HTTP n)"); null once one succeeds. */
  statusError: string | null
  /** Why the last start failed, with its code and status; null once a start begins. */
  startError: string | null
  /**
   * Why the most recent stop/pause/resume failed ("reason (code · HTTP n)"), readable
   * right after the call resolves to null; the `error` state only lands on the next render.
   */
  getLastActionError: () => string | null
}

// GVM keeps the return-null contract on a failed start; handleConfirmGvm reads the error branch.
const GVM: SingleScanSpec<'gvm'> = {
  kind: 'gvm',
  segment: 'gvm',
  startFailed: 'Failed to start GVM scan',
  stopFailed: 'Failed to stop GVM scan',
  pauseFailed: 'Failed to pause GVM scan',
  resumeFailed: 'Failed to resume GVM scan',
  startThrows: false,
}

/** GVM's part of the project's shared scan status (useScanStatus), and its actions. */
export function useGvmStatus(options: UseGvmStatusOptions): UseGvmStatusReturn {
  const scan = useSingleScan(GVM, options)
  return useMemo(() => ({
    state: scan.state,
    isLoading: scan.isLoading,
    error: scan.error,
    refetch: scan.refetch,
    startGvm: scan.start,
    stopGvm: scan.stop,
    pauseGvm: scan.pause,
    resumeGvm: scan.resume,
    getLastStartError: scan.getLastStartError,
    statusError: scan.statusError,
    startError: scan.startError,
    getLastActionError: scan.getLastActionError,
  }), [scan])
}

export default useGvmStatus
