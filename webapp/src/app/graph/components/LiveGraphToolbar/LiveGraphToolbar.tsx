'use client'

/**
 * The graph toolbar with the polls only it shows: the person's tunnels, their own Kali sandbox and
 * the sandboxes' sessions and jobs (PAUSE ALL is pressable for Kali work alone). An answer that
 * changed re-renders this leaf, not GraphPage; one that did not change re-renders nothing (the
 * reads are React Query queries, structurally shared, or a boolean).
 */
import { memo, useCallback, type ComponentProps } from 'react'
import { GraphToolbar } from '../GraphToolbar'
import { useOwnSandboxRunning } from '../GraphToolbar/useOwnSandboxRunning'
import { useTunnelStatus } from '../../hooks/useTunnelStatus'
import { useActiveSessions } from '@/hooks/useActiveSessions'

type GraphToolbarProps = ComponentProps<typeof GraphToolbar>

export interface LiveGraphToolbarProps
  extends Omit<GraphToolbarProps, 'tunnelStatus' | 'isKaliActive' | 'onEmergencyPauseAll'> {
  userId: string | null
  /** The graph read has answered (useAfterGraph): the polls wait for it. */
  afterGraphReady: boolean
  /** The page's PAUSE ALL; it calls `refreshKali` once the press is done, to re-read the sandbox state shown here. */
  onEmergencyPauseAll: (refreshKali: () => void) => Promise<void>
}

export const LiveGraphToolbar = memo(function LiveGraphToolbar({
  userId,
  afterGraphReady,
  onEmergencyPauseAll,
  ...toolbar
}: LiveGraphToolbarProps) {
  const tunnelStatus = useTunnelStatus(userId, afterGraphReady)
  const activeSessions = useActiveSessions({ enabled: afterGraphReady })
  const ownSandbox = useOwnSandboxRunning(!!toolbar.projectId)
  const isKaliActive = ownSandbox.running || activeSessions.totalCount > 0 || activeSessions.jobs.length > 0

  const refreshSandbox = ownSandbox.refresh
  const refetchSessions = activeSessions.refetch
  const refreshKali = useCallback(() => {
    refreshSandbox()
    void refetchSessions()
  }, [refreshSandbox, refetchSessions])
  const pauseAll = useCallback(() => { void onEmergencyPauseAll(refreshKali) }, [onEmergencyPauseAll, refreshKali])

  return (
    <GraphToolbar
      {...toolbar}
      tunnelStatus={tunnelStatus}
      isKaliActive={isKaliActive}
      onEmergencyPauseAll={pauseAll}
    />
  )
})
