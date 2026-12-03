'use client'

import { useMemo } from 'react'
import type { SupplyChainState } from '@/lib/recon-types'
import type { ScanStartError } from '@/lib/scanStartError'
import { useSingleScan, type SingleScanOptions, type SingleScanSpec } from './useScanActions'

type UseSupplyChainStatusOptions = SingleScanOptions

interface UseSupplyChainStatusReturn {
  state: SupplyChainState | null
  isLoading: boolean
  error: string | null
  refetch: () => Promise<void>
  startSupplyChain: () => Promise<SupplyChainState | null>
  stopSupplyChain: () => Promise<SupplyChainState | null>
  pauseSupplyChain: () => Promise<SupplyChainState | null>
  resumeSupplyChain: () => Promise<SupplyChainState | null>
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

const SUPPLY_CHAIN: SingleScanSpec<'supplyChain'> = {
  kind: 'supplyChain',
  segment: 'supply-chain',
  startFailed: 'Failed to start Supply-Chain scan',
  stopFailed: 'Failed to stop Supply-Chain scan',
  pauseFailed: 'Failed to pause supply-chain',
  resumeFailed: 'Failed to resume supply-chain',
  startThrows: true,
}

/** The Supply-Chain scan's part of the project's shared scan status (useScanStatus), and its actions. */
export function useSupplyChainStatus(options: UseSupplyChainStatusOptions): UseSupplyChainStatusReturn {
  const scan = useSingleScan(SUPPLY_CHAIN, options)
  return useMemo(() => ({
    state: scan.state,
    isLoading: scan.isLoading,
    error: scan.error,
    refetch: scan.refetch,
    startSupplyChain: scan.start,
    stopSupplyChain: scan.stop,
    pauseSupplyChain: scan.pause,
    resumeSupplyChain: scan.resume,
    getLastStartError: scan.getLastStartError,
    statusError: scan.statusError,
    startError: scan.startError,
    getLastActionError: scan.getLastActionError,
  }), [scan])
}

export default useSupplyChainStatus
