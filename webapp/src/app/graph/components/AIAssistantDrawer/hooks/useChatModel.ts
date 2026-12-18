import { useCallback, useState, useSyncExternalStore } from 'react'
import { hashKey, useQueryClient, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { readApiError } from '@/lib/apiError'
import { chatModel } from '@/lib/conversationModel'
import { projectKeys } from '@/lib/queryKeys'
import { conversationKeys, patchConversationRows, type Conversation } from '@/hooks/useConversations'

export const CHAT_MODEL_SAVE_FAILED = 'Could not change the model of this chat'

/** A chat whose row the drawer has seen: it exists, with its own model (null: none of its own). */
export interface StoredChatModel {
  exists: true
  model: string | null
}

export interface ChatModelState {
  /** The model this chat runs on: its own, a pick waiting for its first message, else the project's. */
  model: string
  /**
   * Make `modelId` this chat's model. A chat with a row is changed at once (PUT .../model); a new chat
   * keeps the pick until its first message creates the row (`pendingFor`). Throws the ApiError of a
   * refused change, whose message carries the code and HTTP status.
   */
  pick: (modelId: string) => Promise<void>
  /** The pick a chat not created yet waits with, for the create of `sessionId`; undefined otherwise. */
  pendingFor: (sessionId: string) => string | undefined
  /** A row the drawer created or loaded: its model is the chat's from now on. */
  known: (sessionId: string, model: string | null | undefined) => void
}

/**
 * What the cache holds under `queryKey`, re-rendered when it changes. No observer: an observer would
 * hand the query its own options, and the conversation list's reader is another hook's.
 */
function useCachedData<T>(queryClient: QueryClient, queryKey: QueryKey): T | undefined {
  const hash = hashKey(queryKey)
  const subscribe = useCallback((notify: () => void) => queryClient.getQueryCache().subscribe((event) => {
    if (event.query.queryHash === hash) notify()
  }), [queryClient, hash])
  // getQueryData answers the same reference until the data changes: a stable snapshot.
  const read = useCallback(() => queryClient.getQueryCache().get<T>(hash)?.state.data, [queryClient, hash])
  return useSyncExternalStore(subscribe, read, read)
}

/**
 * Each chat's own agent model (lib/conversationModel.ts) as the drawer shows and changes it. It reads
 * nothing itself: the model comes from the rows the drawer already holds, the conversation list (W2-D:
 * a restore never reads the list again) and the rows it creates or loads (`known`), so a chat older
 * than the list still shows its own model once it is opened. A pick changes only this chat.
 */
export function useChatModel(projectId: string, sessionId: string, projectModel: string | null | undefined): ChatModelState {
  const queryClient = useQueryClient()
  const enabled = !!projectId && !!sessionId
  const seen = useCachedData<StoredChatModel>(queryClient, projectKeys.chatModel(projectId, sessionId))
  const listed = useCachedData<Conversation[]>(queryClient, conversationKeys.list(projectId))
    ?.find((c) => c.sessionId === sessionId)
  const [pending, setPending] = useState<{ sessionId: string; model: string } | null>(null)
  const waiting = pending && pending.sessionId === sessionId ? pending.model : null

  const known = useCallback((sid: string, model: string | null | undefined) => {
    queryClient.setQueryData<StoredChatModel>(projectKeys.chatModel(projectId, sid), { exists: true, model: model ?? null })
    setPending((p) => (p && p.sessionId === sid ? null : p))
  }, [projectId, queryClient])

  const pick = useCallback(async (modelId: string) => {
    if (!enabled) return
    const res = await fetch(`/api/conversations/by-session/${encodeURIComponent(sessionId)}/model`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentModel: modelId }),
    })
    // No row with this session yet (a new chat): the pick waits for the create of its first message.
    // A row the drawer has seen is a refusal when answered 404, never a chat still to create.
    const seenRow = queryClient.getQueryData(projectKeys.chatModel(projectId, sessionId)) !== undefined
      || (queryClient.getQueryData<Conversation[]>(conversationKeys.list(projectId)) ?? []).some((c) => c.sessionId === sessionId)
    if (res.status === 404 && !seenRow) {
      setPending({ sessionId, model: modelId })
      return
    }
    if (!res.ok) throw await readApiError(res, CHAT_MODEL_SAVE_FAILED)
    const saved = (await res.json()) as { agentModel?: string | null }
    const model = saved.agentModel ?? modelId
    known(sessionId, model)
    patchConversationRows(queryClient, projectId, { sessionId }, { agentModel: model })
  }, [enabled, known, projectId, queryClient, sessionId])

  const pendingFor = useCallback(
    (sid: string) => (pending && pending.sessionId === sid ? pending.model : undefined),
    [pending],
  )

  const own = seen ? seen.model : listed ? listed.agentModel ?? null : null
  return { model: chatModel(own ?? waiting, projectModel), pick, pendingFor, known }
}
