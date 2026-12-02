'use client'

/**
 * Which chat sessions of a project are the viewer's own, so "Open chat" is
 * offered only where it can open something. A chat belongs to the person who
 * wrote it: an owner looking at an agent finding a collaborator's session
 * found must not get a button that opens nothing.
 *
 * Read from the viewer's conversation list (`GET /api/conversations`, which
 * asks agent:chat): without that permission, or when the read fails, no
 * session is the viewer's and no button shows. The list answers its newest
 * rows only; a session it may have left out is read by itself, once.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { isWholeConversationList } from '@/lib/conversationList'
import { conversationKeys, readListedConversation, useConversationList } from './useConversations'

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

interface OwnSessions {
  ids: Set<string>
  /** The list holds every row: a session it does not name is not the viewer's. */
  whole: boolean
}

function ownSessions(rows: unknown): OwnSessions {
  return { ids: ownSessionIds(rows), whole: !Array.isArray(rows) || isWholeConversationList(rows) }
}

/**
 * `isOwn(sessionId)` for the project, from the shared conversation list; read again whenever
 * `refreshKey` changes (the page passes the AI drawer's open state, since a chat started there is a new
 * session of the viewer's). The other readers of the list share that read.
 *
 * A session the list leaves out while it is at its limit is unknown: `isOwn` answers false for it and
 * reads that one session; its answer re-renders the caller with the new `isOwn`.
 */
export function useOwnChatSessions(projectId: string | null | undefined, refreshKey?: unknown) {
  const queryClient = useQueryClient()
  const { data: listed } = useConversationList(projectId, { select: ownSessions })
  const [beyondList, setBeyondList] = useState<ReadonlyMap<string, boolean>>(() => new Map())
  const askedRef = useRef(new Set<string>())

  const seenKeyRef = useRef(refreshKey)
  useEffect(() => {
    if (Object.is(seenKeyRef.current, refreshKey)) return
    seenKeyRef.current = refreshKey
    if (projectId) void queryClient.invalidateQueries({ queryKey: conversationKeys.list(projectId), exact: true })
  }, [projectId, refreshKey, queryClient])

  return useCallback((sessionId: string) => {
    if (!projectId || !listed) return false
    if (listed.ids.has(sessionId)) return true
    if (listed.whole) return false
    const key = `${projectId}\n${sessionId}`
    const known = beyondList.get(key)
    if (known !== undefined) return known
    if (!askedRef.current.has(key)) {
      askedRef.current.add(key)
      // Asked while a caller renders: the read starts after that render, never inside it.
      queueMicrotask(() => {
        void readListedConversation(projectId, { sessionId }).then((row) => {
          setBeyondList((prev) => new Map(prev).set(key, ownSessionIds(row ? [row] : []).has(sessionId)))
        })
      })
    }
    return false
  }, [projectId, listed, beyondList])
}
