'use client'

import { useQuery } from '@tanstack/react-query'
import { fetchJson } from '@/lib/apiError'
import { queryClass, staticKeys } from '@/lib/queryKeys'

const ipOf = (data: { detectedHostIp?: unknown } | null): string =>
  typeof data?.detectedHostIp === 'string' ? data.detectedHostIp : ''

/**
 * The Docker host's LAN IP (detected by redamon.sh, served by the agent), which the project
 * settings UI suggests as the reverse-shell LHOST (issue #180).
 *
 * Mode-independent by design: it is NOT sourced from /defaults (which is fetched create-mode only
 * and collapses into the saved form data). A container cannot read the host's live LAN IP, so the
 * value changes with a stack restart, which a page left open outlives: each reader that is
 * `enabled` (e.g. a settings modal opening) shows the cached value and reads it again (Slow).
 * Returns '' on any failure; the caller then shows no suggestion, and a later reader asks again.
 */
export function useDetectedHostIp(enabled: boolean = true): string {
  const read = useQuery({
    queryKey: staticKeys.hostIp(),
    queryFn: ({ signal }) =>
      fetchJson<{ detectedHostIp?: unknown } | null>('/api/agent/host-ip', { signal, cache: 'no-store' }, 'Could not read the host IP'),
    select: ipOf,
    enabled,
    ...queryClass.slow,
  })
  return read.data ?? ''
}
