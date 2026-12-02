'use client'

/**
 * The sessions tab with its own read of the sandboxes' sessions and jobs (every 3 s while shown):
 * a new answer re-renders this view, not GraphPage.
 */
import { useActiveSessions } from '@/hooks/useActiveSessions'
import { ActiveSessions } from '../ActiveSessions'

export function LiveSessionsView({ projectId }: { projectId: string }) {
  const activeSessions = useActiveSessions({ fastPoll: true })
  return (
    <ActiveSessions
      sessions={activeSessions.sessions}
      jobs={activeSessions.jobs}
      nonMsfSessions={activeSessions.nonMsfSessions}
      busyInstances={activeSessions.busyInstances}
      isLoading={activeSessions.isLoading}
      error={activeSessions.error}
      unavailable={activeSessions.unavailableCount}
      projectId={projectId}
      onInteract={activeSessions.interactWithSession}
      onKillSession={activeSessions.killSession}
      onKillJob={activeSessions.killJob}
    />
  )
}
