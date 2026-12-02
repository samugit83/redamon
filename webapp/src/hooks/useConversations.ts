'use client'

import { useState, useCallback, useRef, useEffect } from 'react'
import { useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { STALE_TIME, liveRefetchInterval, projectKeys, queryClass } from '@/lib/queryKeys'
import type { ConversationView } from '@/lib/authz/conversationAccess'
import type { AgentVulnerabilitiesDeleteResult, AgentVulnerabilityMode } from '@/lib/agentVulnerabilities/types'

/**
 * Who wrote a listed or opened conversation and how it opens (step 5.8), sent only with write sharing on:
 * without it every conversation is the viewer's own, as before.
 */
export type ConversationAccess = ConversationView

export interface Conversation {
  id: string
  sessionId: string
  title: string
  status: string
  agentRunning: boolean
  currentPhase: string
  iterationCount: number
  activeSkillId: string
  createdAt: string
  updatedAt: string
  access?: ConversationAccess
}

export interface ConversationWithMessages extends Conversation {
  messages: Array<{
    id: string
    sequenceNum: number
    type: string
    /** The event's payload as the agent streamed it, stored as JSON: its shape depends on `type`. */
    data: unknown
    createdAt: string
  }>
}

export type ConversationAction = 'list' | 'create' | 'delete' | 'load' | 'update' | 'share'

/** A cleanup step the delete route could not do (the agent may still run, chain nodes may remain). */
export interface ConversationDeleteWarning {
  step: 'agent_stop' | 'graph_cleanup' | 'log_cleanup'
  code: string
  status?: number
}

export interface UseConversationsOptions {
  /** A failed call, read into an ApiError whose message carries the code and HTTP status. */
  onError?: (action: ConversationAction, error: ApiError) => void
  /** A delete that went through with steps that did not. */
  onDeleteWarnings?: (warnings: ConversationDeleteWarning[]) => void
  /** A delete that also deleted agent vulnerabilities ("Also delete"): how many went and how many stayed. */
  onAgentVulnerabilitiesDeleted?: (result: AgentVulnerabilitiesDeleteResult) => void
}

const FAILED: Record<ConversationAction, string> = {
  list: 'Failed to fetch conversations',
  create: 'Failed to create conversation',
  delete: 'Failed to delete conversation',
  load: 'Failed to load conversation',
  update: 'Failed to update conversation',
  share: 'Failed to change the session sharing',
}

const EMPTY: Conversation[] = []

/**
 * One query family for a project's conversations (CONV-1): the list, read by the history panel, the
 * restore, "Open chat" and the page's own-session check, and the running rows the toolbar polls.
 * Every reader of a key shares its request.
 */
export const conversationKeys = {
  list: (projectId: string) => projectKeys.conversations(projectId, 'list'),
  running: (projectId: string) => projectKeys.conversations(projectId, 'running'),
}

/** The list read while the history panel is open in an open drawer. */
export const HISTORY_POLL_MS = 5_000

async function readConversations(url: string, signal?: AbortSignal): Promise<Conversation[]> {
  const res = await fetch(url, { signal })
  if (!res.ok) throw await readApiError(res, FAILED.list)
  return res.json()
}

const listUrl = (projectId: string) => `/api/conversations?projectId=${encodeURIComponent(projectId)}`

function listQueryOptions(projectId: string) {
  return {
    queryKey: conversationKeys.list(projectId),
    queryFn: ({ signal }: { signal: AbortSignal }) => readConversations(listUrl(projectId), signal),
    ...queryClass.project,
    // A refused list (no agent:chat) stays refused; the next read asks again.
    retry: false,
  }
}

/**
 * The project's conversation list, shared by every reader. Null reads nothing. `passive` subscribes
 * without reading on mount: the drawer's list is read when the history opens or a restore asks for it.
 */
export function useConversationList<T = Conversation[]>(
  projectId: string | null | undefined,
  { passive = false, select }: { passive?: boolean; select?: (rows: Conversation[]) => T } = {},
) {
  return useQuery<Conversation[], Error, T>({
    ...listQueryOptions(projectId ?? ''),
    enabled: !!projectId && !passive,
    select,
  })
}

/**
 * Keeps the shared list fresh while the history panel is on screen: read when it opens, then every
 * HISTORY_POLL_MS, and nothing once it closes. Its caller reads the rows elsewhere, so a poll renders
 * nothing here (no prop of the answer is watched).
 */
export function useConversationHistoryPoll(projectId: string | null | undefined, onScreen: boolean): void {
  useQuery({
    ...listQueryOptions(projectId ?? ''),
    ...queryClass.live,
    enabled: !!projectId && onScreen,
    refetchInterval: HISTORY_POLL_MS,
    notifyOnChangeProps: [],
  })
}

/**
 * The list for a reader that acts on what it answers. `cached`: the shared list as it is while still
 * fresh (the page read it on load), else read now; without it, read now whatever the cache holds.
 */
export function fetchConversationList(
  queryClient: QueryClient,
  projectId: string,
  { cached = false }: { cached?: boolean } = {},
): Promise<Conversation[]> {
  return queryClient.fetchQuery({ ...listQueryOptions(projectId), staleTime: cached ? STALE_TIME.project : 0 })
}

/**
 * The one row of the project's list with this id or session id, however old (the list answers only its
 * newest CONVERSATION_LIST_LIMIT): the same route, scope and shape as the list, narrowed to it. Null when
 * there is none the person may read in this project, or no answer.
 */
export async function readListedConversation(
  projectId: string,
  where: { id: string } | { sessionId: string },
): Promise<Conversation | null> {
  const [key, value] = 'id' in where ? ['id', where.id] : ['sessionId', where.sessionId]
  try {
    const res = await fetch(`${listUrl(projectId)}&${key}=${encodeURIComponent(value)}`)
    if (!res.ok) return null
    const rows: unknown = await res.json()
    return Array.isArray(rows) && rows[0] ? rows[0] as Conversation : null
  } catch {
    return null
  }
}

// Any row of the answer is a run going: the poll then keeps its 5 s pace.
const RUNNING_POLL = liveRefetchInterval((rows: Conversation[]) => rows.length > 0)

/**
 * The rows with an agent running (`?running=1`), polled for the toolbar badge (the Live class: every
 * 5 s while one runs, every 30 s while none does); null reads nothing. One caller per page polls it:
 * a second observer with an interval would add its own timer.
 */
export function useRunningConversations(projectId: string | null | undefined) {
  return useQuery({
    queryKey: conversationKeys.running(projectId ?? ''),
    queryFn: ({ signal }) => readConversations(`${listUrl(projectId!)}&running=1`, signal),
    enabled: !!projectId,
    ...queryClass.live,
    refetchInterval: RUNNING_POLL,
    retry: false,
  })
}

/** What the toolbar shows and what mounts the closed drawer for a run, from the two reads above. */
export interface AgentStatusSummary {
  activeCount: number
  /** The running rows first, then the listed others: the toolbar counts them and shows the first running one's phase. */
  conversations: Conversation[]
  /** A run of the viewer's own (a row without an access view is the viewer's): only that one has a socket to keep. */
  ownRunning: boolean
}

/**
 * The running read is the fresher one (polled), so it decides which rows run; the list adds the chats that
 * do not, for the count. Before the running read answers, the list's own flags stand.
 */
export function agentStatusSummary(
  listed: Conversation[] | undefined,
  running: Conversation[] | undefined,
): AgentStatusSummary {
  const rows = listed ?? []
  const live = running ?? rows.filter((c) => c.agentRunning)
  const liveIds = new Set(live.map((c) => c.id))
  const idle = rows.filter((c) => !liveIds.has(c.id)).map((c) => (c.agentRunning ? { ...c, agentRunning: false } : c))
  return {
    activeCount: live.length,
    conversations: [...live, ...idle],
    ownRunning: live.some((c) => !c.access || c.access.mine),
  }
}

export function useConversations(projectId: string, userId: string, options: UseConversationsOptions = {}) {
  const queryClient = useQueryClient()
  const listProjectId = projectId && userId ? projectId : null
  // The project's own key: a project switch shows the new project's rows (or the spinner), never the old ones.
  const list = useConversationList(listProjectId, { passive: true })
  const conversations = list.data ?? EMPTY
  // The first read only: a poll's refetch would otherwise render the whole drawer twice per tick.
  const loading = list.isLoading
  // The list's last failure, shown in the history panel; an action's failure
  // goes to onError instead, so it is not read as "the list did not load".
  const error = list.error ? toApiError(list.error, FAILED.list).message : null
  const optionsRef = useRef(options)
  optionsRef.current = options

  const fail = useCallback((action: ConversationAction, err: unknown): ApiError => {
    const apiError = toApiError(err, FAILED[action])
    optionsRef.current.onError?.(action, apiError)
    return apiError
  }, [])

  const patchList = useCallback((update: (rows: Conversation[]) => Conversation[]) => {
    if (!projectId) return
    queryClient.setQueryData<Conversation[]>(conversationKeys.list(projectId), (rows) => (rows ? update(rows) : rows))
  }, [projectId, queryClient])

  // Answers the ApiError on failure, so a caller restoring a session can say why it could not.
  const fetchConversations = useCallback(async (
    { cached = false }: { cached?: boolean } = {},
  ): Promise<Conversation[] | ApiError | undefined> => {
    if (!projectId || !userId) return
    try {
      return await fetchConversationList(queryClient, projectId, { cached })
    } catch (err) {
      return fail('list', err)
    }
  }, [projectId, userId, fail, queryClient])

  const createConversation = useCallback(async (sessionId: string): Promise<Conversation | null> => {
    if (!projectId || !userId) return null

    try {
      const res = await fetch('/api/conversations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, userId, sessionId }),
      })
      if (!res.ok) throw await readApiError(res, FAILED.create)
      const conversation = await res.json()
      patchList(rows => [conversation, ...rows])
      return conversation
    } catch (err) {
      fail('create', err)
      return null
    }
  }, [projectId, userId, fail, patchList])

  /**
   * True when the conversation is gone; the caller keeps its chat otherwise. `mode` is what happens to the
   * vulnerabilities the agent found in it: kept unless the person chose "Also delete".
   */
  const deleteConversation = useCallback(async (id: string, mode: AgentVulnerabilityMode = 'keep'): Promise<boolean> => {
    try {
      const res = await fetch(`/api/conversations/${id}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agentVulnerabilities: mode }),
      })
      if (!res.ok) throw await readApiError(res, FAILED.delete)
      const body = await res.json().catch(() => null)
      patchList(rows => rows.filter(c => c.id !== id))
      // A deleted run is no longer running; the toolbar should not wait for its next poll to say so.
      if (projectId) void queryClient.invalidateQueries({ queryKey: conversationKeys.running(projectId) })
      if (body?.agentVulnerabilities) {
        optionsRef.current.onAgentVulnerabilitiesDeleted?.(body.agentVulnerabilities as AgentVulnerabilitiesDeleteResult)
      }
      if (Array.isArray(body?.warnings) && body.warnings.length > 0) {
        optionsRef.current.onDeleteWarnings?.(body.warnings as ConversationDeleteWarning[])
      }
      return true
    } catch (err) {
      fail('delete', err)
      return false
    }
  }, [fail, patchList, projectId, queryClient])

  const loadConversation = useCallback(async (id: string): Promise<ConversationWithMessages | null> => {
    try {
      const res = await fetch(`/api/conversations/${id}`)
      if (!res.ok) throw await readApiError(res, FAILED.load)
      return await res.json()
    } catch (err) {
      fail('load', err)
      return null
    }
  }, [fail])

  const updateConversation = useCallback(async (id: string, updates: Partial<Conversation>) => {
    try {
      const res = await fetch(`/api/conversations/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updates),
      })
      if (!res.ok) throw await readApiError(res, FAILED.update)
      const updated = await res.json()
      patchList(rows => rows.map(c => c.id === id ? { ...c, ...updated } : c))
    } catch (err) {
      fail('update', err)
    }
  }, [fail, patchList])

  /** Shares one of the viewer's own sessions with the project, read-only, or stops sharing it; true when done. */
  const shareConversation = useCallback(async (id: string, shared: boolean): Promise<boolean> => {
    try {
      const res = await fetch(`/api/conversations/${id}/share`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ shared }),
      })
      if (!res.ok) throw await readApiError(res, FAILED.share)
      patchList(rows => rows.map(c => (c.id === id && c.access ? { ...c, access: { ...c.access, shared } } : c)))
      return true
    } catch (err) {
      fail('share', err)
      return false
    }
  }, [fail, patchList])

  return {
    conversations,
    loading,
    error,
    fetchConversations,
    createConversation,
    deleteConversation,
    loadConversation,
    updateConversation,
    shareConversation,
  }
}

export interface ConversationPolicyState {
  /** The owner lets the co-owners read every session of the project; null until read, or not readable. */
  managersSeeAll: boolean | null
  /** Turns it on or off (the owner only: the route refuses anyone else); answers whether it changed. */
  setManagersSeeAll: (value: boolean) => Promise<boolean>
}

/**
 * The project's "co-owners see every session" (step 5.8), read while `enabled` (write sharing in force and
 * the history open). A refused or missing read leaves it null, and the screen says nothing about it.
 */
export function useConversationPolicy(
  projectId: string,
  enabled: boolean,
  onError?: (error: ApiError) => void,
): ConversationPolicyState {
  const [managersSeeAll, setValue] = useState<boolean | null>(null)
  const onErrorRef = useRef(onError)
  onErrorRef.current = onError

  useEffect(() => {
    setValue(null)
    if (!enabled || !projectId) return
    let live = true
    fetch(`/api/conversations/policy?projectId=${encodeURIComponent(projectId)}`)
      .then(async (res) => (res.ok ? res.json() : null))
      .then((body) => {
        if (live && typeof body?.managersSeeAllConversations === 'boolean') setValue(body.managersSeeAllConversations)
      })
      .catch(() => {})
    return () => { live = false }
  }, [projectId, enabled])

  const setManagersSeeAll = useCallback(async (value: boolean): Promise<boolean> => {
    try {
      const res = await fetch(`/api/conversations/policy?projectId=${encodeURIComponent(projectId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ managersSeeAllConversations: value }),
      })
      if (!res.ok) throw await readApiError(res, 'Failed to change who sees the sessions')
      setValue(value)
      return true
    } catch (err) {
      onErrorRef.current?.(toApiError(err, 'Failed to change who sees the sessions'))
      return false
    }
  }, [projectId])

  return { managersSeeAll, setManagersSeeAll }
}
