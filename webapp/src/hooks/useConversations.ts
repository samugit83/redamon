'use client'

import { useState, useCallback, useRef, useEffect } from 'react'
import { useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { STALE_TIME, liveRefetchInterval, patchQueryData, pollFromLastAnswer, projectKeys, queryClass } from '@/lib/queryKeys'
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
  /** The chat's own agent model (lib/conversationModel.ts); null on a row from before the column. */
  agentModel?: string | null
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
 * Every reader of a key shares its request; what the drawer learns of a row (its socket's run state,
 * a write's answer) is written into both by patchConversationRows, so neither is read again for it.
 */
export const conversationKeys = {
  list: (projectId: string) => projectKeys.conversations(projectId, 'list'),
  running: (projectId: string) => projectKeys.conversations(projectId, 'running'),
}

/** The list read while the history panel is open in an open drawer. */
export const HISTORY_POLL_MS = 5_000
/** The list read for the toolbar's chat count while the page is shown: a chat started elsewhere joins it. */
export const LIST_COUNT_POLL_MS = 30_000

// Counted from the list's last answer: the drawer's socket patches the list far more often.
const HISTORY_POLL = pollFromLastAnswer<Conversation[]>(HISTORY_POLL_MS)
const LIST_COUNT_POLL = pollFromLastAnswer<Conversation[]>(LIST_COUNT_POLL_MS)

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
 * `poll` reads it every LIST_COUNT_POLL_MS while the page is shown (React Query skips a hidden tab's
 * ticks); one reader per page asks for it, the toolbar's count.
 */
export function useConversationList<T = Conversation[]>(
  projectId: string | null | undefined,
  { passive = false, poll = false, select }: { passive?: boolean; poll?: boolean; select?: (rows: Conversation[]) => T } = {},
) {
  return useQuery<Conversation[], Error, T>({
    ...listQueryOptions(projectId ?? ''),
    enabled: !!projectId && !passive,
    ...(poll ? { refetchInterval: LIST_COUNT_POLL } : {}),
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
    refetchInterval: HISTORY_POLL,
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

/**
 * The running rows' poll while none runs. The read is cheap (`?running=1`), and it is how PAUSE ALL
 * and the closed drawer's mount learn of a run started elsewhere (another tab, MCP, a collaborator).
 */
export const RUNNING_IDLE_POLL_MS = 10_000

// Any row of the answer is a run going: the poll then keeps its 5 s pace.
const RUNNING_POLL = liveRefetchInterval((rows: Conversation[]) => rows.length > 0, RUNNING_IDLE_POLL_MS)

/**
 * The rows with an agent running (`?running=1`), polled for the toolbar badge (the Live class: every
 * 5 s while one runs, every RUNNING_IDLE_POLL_MS while none does); null reads nothing. One caller per
 * page polls it: a second observer with an interval would add its own timer.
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

/** The fields of a row that the drawer's socket and its writes learn; nothing else of a row is patched. */
export type ConversationRowPatch = Partial<Pick<Conversation,
  'title' | 'status' | 'agentRunning' | 'currentPhase' | 'iterationCount' | 'activeSkillId' | 'agentModel' | 'updatedAt'>>

const PATCHED_FIELDS = ['title', 'status', 'agentRunning', 'currentPhase', 'iterationCount', 'activeSkillId', 'agentModel', 'updatedAt'] as const

/** `row` with the patch's fields, or `row` itself when none of them changes it. */
function patched(row: Conversation, patch: ConversationRowPatch): Conversation {
  let next: Conversation | null = null
  for (const field of PATCHED_FIELDS) {
    const value = patch[field]
    if (value === undefined || row[field] === value) continue
    next ??= { ...row }
    ;(next as unknown as Record<string, unknown>)[field] = value
  }
  return next ?? row
}

const byUpdatedDesc = (a: Conversation, b: Conversation) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0)

/**
 * Writes what the drawer learnt of one conversation into the project's cached list and running rows,
 * without reading either again: a run that starts joins the running rows (as its list row), one that
 * ends leaves them, a new `updatedAt` moves the row where the list's order puts it. Only rows the
 * caches already hold are touched, so nothing the person may not read is ever added; a row neither
 * holds waits for their next read. Through patchQueryData: the socket reports a run's phase and
 * iteration more often than the polls' pace, and a write that restarted their timers kept them from
 * reading the runs started elsewhere.
 */
export function patchConversationRows(
  queryClient: QueryClient,
  projectId: string,
  match: { id: string } | { sessionId: string },
  patch: ConversationRowPatch,
): void {
  const is = 'id' in match ? (c: Conversation) => c.id === match.id : (c: Conversation) => c.sessionId === match.sessionId
  let listed: Conversation | undefined
  patchQueryData<Conversation[]>(queryClient, conversationKeys.list(projectId), (rows) => {
    const at = rows ? rows.findIndex(is) : -1
    if (!rows || at < 0) return rows
    listed = patched(rows[at], patch)
    if (listed === rows[at]) return rows
    const next = rows.map((c, i) => (i === at ? listed! : c))
    return patch.updatedAt !== undefined ? next.sort(byUpdatedDesc) : next
  })
  patchQueryData<Conversation[]>(queryClient, conversationKeys.running(projectId), (rows) => {
    if (!rows) return rows
    const at = rows.findIndex(is)
    if (patch.agentRunning === false) return at < 0 ? rows : rows.filter((_, i) => i !== at)
    if (at >= 0) {
      const row = patched(rows[at], patch)
      return row === rows[at] ? rows : rows.map((c, i) => (i === at ? row : c))
    }
    return patch.agentRunning === true && listed ? [{ ...listed, agentRunning: true }, ...rows] : rows
  })
}

// The agent writes these on the row itself, asynchronously: the database's copy can lag the socket.
const RUN_STATE_FIELDS = ['agentRunning', 'currentPhase', 'iterationCount'] as const

/**
 * A conversation write's answer (the PATCH's row) written into the cached rows, its run state left
 * out. A write sent just before a run starts answers the database's "not running", which took the
 * run off the running rows (no run in the toolbar, PAUSE ALL off, the poll at its idle pace) until
 * the next poll. The run state comes only from the socket (useConversationRunSync) and the poll.
 */
export function patchConversationFromWrite(
  queryClient: QueryClient,
  projectId: string,
  id: string,
  answer: ConversationRowPatch,
): void {
  const patch: ConversationRowPatch = { ...answer }
  for (const field of RUN_STATE_FIELDS) delete patch[field]
  patchConversationRows(queryClient, projectId, { id }, patch)
}

/** Takes the deleted row out of the cached list and running rows: the delete's answer is that it is gone. */
function removeConversationRow(queryClient: QueryClient, projectId: string, id: string): void {
  for (const key of [conversationKeys.list(projectId), conversationKeys.running(projectId)]) {
    patchQueryData<Conversation[]>(queryClient, key, (rows) => (rows?.some((c) => c.id === id) ? rows.filter((c) => c.id !== id) : rows))
  }
}

/**
 * The run of the session on the drawer's socket, written into the conversation queries as the socket
 * reports it (a query sent, a run's end, a phase, a reconnect's `agent_running`): the toolbar's badge
 * and the history show it at once, and no read is made for it. Only the row of `sessionId` is
 * written, and only on a change seen while that session is on the socket: the state a session lands
 * with is the drawer's default or the row's own (a restore), never news, and a page reloaded onto a
 * running session must not mark it idle before its socket says anything.
 */
export function useConversationRunSync(
  projectId: string,
  sessionId: string,
  run: { running: boolean; currentPhase: string; iterationCount: number },
): void {
  const queryClient = useQueryClient()
  const { running, currentPhase, iterationCount } = run
  // Compared by value, so an effect run again with nothing new (Strict Mode's second run) writes nothing.
  const seenRef = useRef<{ on: string; running: boolean; currentPhase: string; iterationCount: number } | null>(null)
  useEffect(() => {
    const on = `${projectId}\n${sessionId}`
    const seen = seenRef.current
    seenRef.current = { on, running, currentPhase, iterationCount }
    if (!projectId || !sessionId || seen?.on !== on) return
    if (seen.running === running && seen.currentPhase === currentPhase && seen.iterationCount === iterationCount) return
    patchConversationRows(queryClient, projectId, { sessionId }, { agentRunning: running, currentPhase, iterationCount })
  }, [queryClient, projectId, sessionId, running, currentPhase, iterationCount])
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
    patchQueryData<Conversation[]>(queryClient, conversationKeys.list(projectId), (rows) => (rows ? update(rows) : rows))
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

  /** `agentModel` is a model picked in the drawer before the chat's first message; left out, the project's. */
  const createConversation = useCallback(async (sessionId: string, agentModel?: string): Promise<Conversation | null> => {
    if (!projectId || !userId) return null

    try {
      const res = await fetch('/api/conversations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId, userId, sessionId, ...(agentModel ? { agentModel } : {}) }),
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
      // A deleted run is no longer running either: the toolbar does not wait for its next poll to say so.
      if (projectId) removeConversationRow(queryClient, projectId, id)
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
  }, [fail, projectId, queryClient])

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
      if (projectId) patchConversationFromWrite(queryClient, projectId, id, await res.json())
    } catch (err) {
      fail('update', err)
    }
  }, [fail, projectId, queryClient])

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
