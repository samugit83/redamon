'use client'

import { useContext } from 'react'
import { useQuery } from '@tanstack/react-query'
import { readApiError } from '@/lib/apiError'
import { AuthContext } from '@/providers/authContext'

// Shape returned by the orchestrator GET /system/stats (Part 5).
export interface SystemStats {
  mem: {
    host_total: number
    available: number
    os_headroom: number
    service_baseline: number
    scan_pool: number
    /** Every reservation: scans' and Kali sandboxes' bytes together. */
    committed: number
    /** Scans only. */
    active_scans: number
    // Kali sandboxes (group 1); absent from an orchestrator older than the sandbox class.
    active_sandboxes?: number
    sandbox_committed?: number
    sandbox_envelope?: number
    remaining_for_new: number
    pressure: 'ok' | 'warn' | 'critical'
  }
  cpu: { percent: number; cores: number }
  disk?: { total: number; free: number } | null
  governor_enabled: boolean
}

/** The footer meter is informational; every tab of every person polls it. */
export const SYSTEM_STATS_POLL_MS = 15_000

/**
 * The footer meter's poll. It waits for a signed-in person (no 401s on a signed-out page) and
 * stops at a 401, when the session ended under it. Outside an AuthProvider (a component rendered
 * on its own) there is no session to wait for.
 */
export function useSystemStats() {
  const auth = useContext(AuthContext)
  const signedIn = auth === null || !!auth.user
  return useQuery<SystemStats>({
    queryKey: ['system', 'stats'],
    queryFn: async () => {
      const res = await fetch('/api/system/stats', { cache: 'no-store' })
      if (!res.ok) throw await readApiError(res, 'Failed to fetch system stats')
      return res.json()
    },
    enabled: signedIn,
    refetchInterval: (query) =>
      (query.state.error as { status?: unknown } | null)?.status === 401 ? false : SYSTEM_STATS_POLL_MS,
    staleTime: SYSTEM_STATS_POLL_MS - 1_000,
    retry: false,
  })
}

export const GB = 1024 ** 3
export const toGB = (bytes: number, digits = 1) => (bytes / GB).toFixed(digits)
