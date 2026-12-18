import { useCallback, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { readApiError } from '@/lib/apiError'
import { chatModel } from '@/lib/conversationModel'
import { projectKeys, queryClass } from '@/lib/queryKeys'
import { patchConversationRows } from '@/hooks/useConversations'

export const CHAT_MODEL_READ_FAILED = "Could not read this chat's model"
export const CHAT_MODEL_SAVE_FAILED = 'Could not change the model of this chat'

/** What the chat's row says: whether it exists yet, and its own model. */
export interface StoredChatModel {
  exists: boolean
  model: string | null
}

async function readStoredChatModel(projectId: string, sessionId: string, signal?: AbortSignal): Promise<StoredChatModel> {
  const url = `/api/conversations?projectId=${encodeURIComponent(projectId)}&sessionId=${encodeURIComponent(sessionId)}`
  const res = await fetch(url, { signal })
  if (!res.ok) throw await readApiError(res, CHAT_MODEL_READ_FAILED)
  const rows = (await res.json()) as Array<{ sessionId?: string; agentModel?: string | null }>
  const row = Array.isArray(rows) ? rows.find(r => r.sessionId === sessionId) : undefined
  return row ? { exists: true, model: row.agentModel ?? null } : { exists: false, model: null }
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
  /** The row the drawer just created: its model is the chat's from now on. */
  created: (sessionId: string, model: string | null | undefined) => void
}

/**
 * Each chat's own agent model (lib/conversationModel.ts) as the drawer shows and changes it. Read
 * per session from the chat's own row, so a chat older than the history list still shows its model,
 * and a pick changes only this chat.
 */
export function useChatModel(projectId: string, sessionId: string, projectModel: string | null | undefined): ChatModelState {
  const queryClient = useQueryClient()
  const enabled = !!projectId && !!sessionId
  const stored = useQuery({
    queryKey: projectKeys.chatModel(projectId, sessionId),
    queryFn: ({ signal }) => readStoredChatModel(projectId, sessionId, signal),
    enabled,
    ...queryClass.project,
    retry: false,
  })
  const [pending, setPending] = useState<{ sessionId: string; model: string } | null>(null)
  const waiting = pending && pending.sessionId === sessionId ? pending.model : null

  const pick = useCallback(async (modelId: string) => {
    if (!enabled) return
    const key = projectKeys.chatModel(projectId, sessionId)
    const now: StoredChatModel = queryClient.getQueryData<StoredChatModel>(key)
      ?? await queryClient.fetchQuery<StoredChatModel>({ queryKey: key, queryFn: ({ signal }) => readStoredChatModel(projectId, sessionId, signal) })
    if (!now.exists) {
      setPending({ sessionId, model: modelId })
      return
    }
    const res = await fetch(`/api/conversations/by-session/${encodeURIComponent(sessionId)}/model`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentModel: modelId }),
    })
    if (!res.ok) throw await readApiError(res, CHAT_MODEL_SAVE_FAILED)
    const saved = (await res.json()) as { agentModel?: string | null }
    const model = saved.agentModel ?? modelId
    queryClient.setQueryData<StoredChatModel>(key, { exists: true, model })
    patchConversationRows(queryClient, projectId, { sessionId }, { agentModel: model })
  }, [enabled, projectId, queryClient, sessionId])

  const pendingFor = useCallback(
    (sid: string) => (pending && pending.sessionId === sid ? pending.model : undefined),
    [pending],
  )

  const created = useCallback((sid: string, model: string | null | undefined) => {
    queryClient.setQueryData<StoredChatModel>(projectKeys.chatModel(projectId, sid), { exists: true, model: model ?? null })
    setPending(p => (p && p.sessionId === sid ? null : p))
  }, [projectId, queryClient])

  const own = stored.data?.exists ? stored.data.model : null
  return { model: chatModel(own ?? waiting, projectModel), pick, pendingFor, created }
}
