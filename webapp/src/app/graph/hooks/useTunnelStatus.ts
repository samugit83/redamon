'use client'

import { useQuery } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, userKeys } from '@/lib/queryKeys'
import type { TunnelStatus } from '../components/ViewTabs'

/** How often the graph page asks which of the person's tunnels are up, while the tab is shown. */
export const TUNNEL_POLL_MS = 10_000

/**
 * The signed-in person's tunnels, for the graph page's indicator, asked every TUNNEL_POLL_MS once
 * `enabled`. A hidden tab asks nothing (React Query skips a hidden tab's ticks) and asks at once
 * when shown again; a failed read keeps the last answer.
 */
export function useTunnelStatus(userId: string | null, enabled: boolean): TunnelStatus | undefined {
  return useQuery({
    queryKey: userKeys.tunnelStatus(userId ?? ''),
    queryFn: ({ signal }) =>
      fetchJson<TunnelStatus>('/api/agent/tunnel-status', { signal, priority: 'low' }, 'Tunnel status unavailable'),
    enabled: enabled && !!userId,
    ...queryClass.live,
    refetchInterval: TUNNEL_POLL_MS,
  }).data
}
