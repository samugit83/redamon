'use client'

import { useCallback, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { patchConversationFromWrite } from './useConversations'

/** `projectId`: the project whose conversation queries a write's answer is written into. */
export function useChatPersistence(conversationId: string | null, projectId?: string) {
  const queryClient = useQueryClient()
  const batchRef = useRef<Array<{ type: string; data: unknown }>>([])
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const flush = useCallback(async () => {
    if (!conversationId || batchRef.current.length === 0) return

    const messages = [...batchRef.current]
    batchRef.current = []

    try {
      await fetch(`/api/conversations/${conversationId}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ messages }),
      })
    } catch (err) {
      // Non-critical - agent backend also persists
      console.warn('Chat persistence flush failed:', err)
    }
  }, [conversationId])

  const saveMessage = useCallback((type: string, data: unknown) => {
    if (!conversationId) return

    batchRef.current.push({ type, data })

    // Flush immediately for important messages, debounce for streaming items
    const immediate = ['user_message', 'assistant_message', 'error', 'approval_request', 'question_request', 'task_complete']
    if (immediate.includes(type)) {
      if (flushTimerRef.current) {
        clearTimeout(flushTimerRef.current)
        flushTimerRef.current = null
      }
      flush()
    } else {
      // Debounce streaming items (thinking, tool_start, tool_complete, plan_start, plan_complete, plan_analysis, deep_think) in 500ms windows
      if (!flushTimerRef.current) {
        flushTimerRef.current = setTimeout(() => {
          flushTimerRef.current = null
          flush()
        }, 500)
      }
    }
  }, [conversationId, flush])

  // `id` names another conversation than the one open: a restore clearing the skill of the
  // conversation it is opening, before this hook has it. The answer is the row (its new title and
  // updatedAt): the history shows it without reading the list again; its run state is not taken.
  const updateConversation = useCallback(async (updates: Record<string, unknown>, id: string | null = conversationId) => {
    if (!id) return
    try {
      const res = await fetch(`/api/conversations/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updates),
      })
      if (res.ok && projectId) patchConversationFromWrite(queryClient, projectId, id, await res.json())
    } catch (err) {
      console.warn('Conversation update failed:', err)
    }
  }, [conversationId, projectId, queryClient])

  return { saveMessage, updateConversation, flush }
}
