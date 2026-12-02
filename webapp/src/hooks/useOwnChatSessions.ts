'use client'

/**
 * Which chat sessions of a project are the viewer's own, so "Open chat" is
 * offered only where it can open something. A chat belongs to the person who
 * wrote it: an owner looking at an agent finding a collaborator's session
 * found must not get a button that opens nothing.
 *
 * Read from the viewer's conversation list (`GET /api/conversations`, which
 * asks agent:chat): without that permission, or when the read fails, no
 * session is the viewer's and no button shows.
 */
import { useCallback, useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { conversationKeys, useConversationList } from './useConversations'

interface ConversationRow { sessionId?: unknown; access?: { mine?: unknown } | null }

/** The session ids of the rows the viewer wrote; a row without an access view is the viewer's own. */
export function ownSessionIds(rows: unknown): Set<string> {
  const ids = new Set<string>()
  if (!Array.isArray(rows)) return ids
  for (const r of rows as ConversationRow[]) {
    if (!r || typeof r.sessionId !== 'string' || !r.sessionId) continue
    if (r.access && r.access.mine !== true) continue
    ids.add(r.sessionId)
  }
  return ids
}

/**
 * `isOwn(sessionId)` for the project, from the shared conversation list; read again whenever
 * `refreshKey` changes (the page passes the AI drawer's open state, since a chat started there is a new
 * session of the viewer's). The other readers of the list share that read.
 */
export function useOwnChatSessions(projectId: string | null | undefined, refreshKey?: unknown) {
  const queryClient = useQueryClient()
  const { data: ids } = useConversationList(projectId, { select: ownSessionIds })

  const seenKeyRef = useRef(refreshKey)
  useEffect(() => {
    if (Object.is(seenKeyRef.current, refreshKey)) return
    seenKeyRef.current = refreshKey
    if (projectId) void queryClient.invalidateQueries({ queryKey: conversationKeys.list(projectId), exact: true })
  }, [projectId, refreshKey, queryClient])

  return useCallback(
    (sessionId: string) => !!projectId && !!ids && ids.has(sessionId),
    [projectId, ids],
  )
}
