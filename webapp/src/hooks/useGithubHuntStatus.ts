'use client'

import { useMemo } from 'react'
import type { GithubHuntState } from '@/lib/recon-types'
import type { ScanStartError } from '@/lib/scanStartError'
import { useSingleScan, type SingleScanOptions, type SingleScanSpec } from './useScanActions'

type UseGithubHuntStatusOptions = SingleScanOptions

interface UseGithubHuntStatusReturn {
  state: GithubHuntState | null
  isLoading: boolean
  error: string | null
  refetch: () => Promise<void>
  startGithubHunt: () => Promise<GithubHuntState | null>
  stopGithubHunt: () => Promise<GithubHuntState | null>
  pauseGithubHunt: () => Promise<GithubHuntState | null>
  resumeGithubHunt: () => Promise<GithubHuntState | null>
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

const GITHUB_HUNT: SingleScanSpec<'githubHunt'> = {
  kind: 'githubHunt',
  segment: 'github-hunt',
  startFailed: 'Failed to start GitHub Secret Hunt',
  stopFailed: 'Failed to stop GitHub Secret Hunt',
  pauseFailed: 'Failed to pause GitHub hunt',
  resumeFailed: 'Failed to resume GitHub hunt',
  startThrows: true,
}

/** GitHub Hunt's part of the project's shared scan status (useScanStatus), and its actions. */
export function useGithubHuntStatus(options: UseGithubHuntStatusOptions): UseGithubHuntStatusReturn {
  const scan = useSingleScan(GITHUB_HUNT, options)
  return useMemo(() => ({
    state: scan.state,
    isLoading: scan.isLoading,
    error: scan.error,
    refetch: scan.refetch,
    startGithubHunt: scan.start,
    stopGithubHunt: scan.stop,
    pauseGithubHunt: scan.pause,
    resumeGithubHunt: scan.resume,
    getLastStartError: scan.getLastStartError,
    statusError: scan.statusError,
    startError: scan.startError,
    getLastActionError: scan.getLastActionError,
  }), [scan])
}

export default useGithubHuntStatus
