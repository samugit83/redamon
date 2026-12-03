'use client'

import { useEffect, useCallback, useContext, useMemo } from 'react'
import { useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import type { MsfSession, MsfJob, NonMsfSession, SessionInteractResult, SessionsData } from '@/lib/websocket-types'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { liveRefetchInterval, queryClass, userKeys } from '@/lib/queryKeys'
import { useCan, useRbacFlags } from '@/hooks/useCan'
import { AuthContext } from '@/providers/authContext'

export type SessionsAccess = 'pending' | 'allowed' | 'refused'

/**
 * Whether the shell-sessions list may be asked for: GET /api/agent/sessions asks agent:sessions with
 * no project (step 3.9). 'refused' only with RBAC_PERMISSIONS_ENABLED on and the permission missing
 * from /api/auth/me's set; 'pending' while that answer is read, since the switch is unknown until
 * then. With the switch off, or with no AuthProvider above, 'allowed', as before the switch (DV-30).
 * Which sessions the list holds stays the server's rule (1.13), so nothing else is gated here.
 */
export function useSessionsAccess(): SessionsAccess {
  const authLoading = useContext(AuthContext)?.isLoading ?? false
  const flags = useRbacFlags()
  const held = useCan('agent:sessions')
  if (authLoading) return 'pending'
  return flags?.permissions === true && !held ? 'refused' : 'allowed'
}

/**
 * A session or job to drive: its number and the Kali sandbox instance it runs in (every console
 * numbers from 1; group 1, TD-11). A row without an instance is no drive target (the route answers
 * 400 `sandbox_required`).
 */
export interface SessionRef {
  id: number
  sandbox?: string | null
}

/** The key of a row: (sandbox, number), so two sandboxes' session 1 are two rows. */
export function sessionRowKey(row: { id: number | string; sandbox?: string | null }): string {
  return `${row.sandbox ?? ''}:${row.id}`
}

function refOf(target: number | SessionRef): SessionRef {
  return typeof target === 'number' ? { id: target, sandbox: null } : target
}

/**
 * A row as the lists show it. `listedAt` (ms): the last answer that listed it. `staleSince` (ms) marks
 * a row kept from an earlier answer because its sandbox did not answer this one: when an answer first
 * left it out.
 */
export type ShownRow<T> = T & { listedAt?: number; staleSince?: number }

export interface ShownSessionLists {
  sessions: ShownRow<MsfSession>[]
  jobs: ShownRow<MsfJob>[]
  nonMsfSessions: ShownRow<NonMsfSession>[]
}

export const NO_SESSION_ROWS: ShownSessionLists = { sessions: [], jobs: [], nonMsfSessions: [] }

/**
 * How long after an answer last listed it a row may still be shown while its sandbox does not answer.
 * The session manager answers the list from its cache while a command holds the console, so a sandbox
 * silent through a minute of polls is down or overloaded, not busy with a command; past that its last
 * rows say nothing about now.
 */
export const STALE_ROW_MAX_MS = 60_000

/** GET /api/agent/sessions's answer, as far as the lists read it. */
type SessionsAnswer = Partial<Record<'sessions' | 'jobs' | 'non_msf_sessions' | 'unavailable_count' | 'unavailable' | 'busy', unknown>>

/** How many sandboxes the agent could not ask; 0 for a missing or malformed count. */
export function unavailableCountOf(answer: SessionsAnswer): number {
  const n = answer.unavailable_count
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 0 ? n : 0
}

/** A list of the answer, each row stamped `listedAt`. A row's fields come from its sandbox: its own marks are dropped. */
function rowsOf<T>(value: unknown, now: number): ShownRow<T>[] {
  if (!Array.isArray(value)) return []
  return value
    .filter((row): row is Record<string, unknown> => !!row && typeof row === 'object')
    .map(({ staleSince: _planted, listedAt: _plantedToo, ...own }) => ({ ...own, listedAt: now }) as ShownRow<T>)
}

function instanceOf(row: { sandbox?: unknown }): string | null {
  return typeof row.sandbox === 'string' && row.sandbox ? row.sandbox : null
}

/**
 * The lists to show after `answer`, given those `shown` before (group 1, S16b).
 *
 * The agent asks every sandbox with a short budget each and answers without the rows of one that
 * did not answer: replacing the lists would drop the very row someone is typing into. So a row shown
 * before is kept, marked `staleSince`, when its sandbox (a tagged instance; never a row without one)
 * lists nothing in this answer and the answer names it in `unavailable`. The
 * webapp names to each viewer only the silent instances that could hold rows that viewer may see
 * (agentSessionsAccess `visibleSessions`); a count without names keeps nothing.
 *
 * A kept row goes once its sandbox answers again, or STALE_ROW_MAX_MS after an answer last listed it
 * (failed reads in between count against it). No row is ever added.
 */
export function nextSessionLists(shown: ShownSessionLists, answer: SessionsAnswer, now: number): ShownSessionLists {
  const live: ShownSessionLists = {
    sessions: rowsOf<MsfSession>(answer.sessions, now),
    jobs: rowsOf<MsfJob>(answer.jobs, now),
    nonMsfSessions: rowsOf<NonMsfSession>(answer.non_msf_sessions, now),
  }
  if (unavailableCountOf(answer) === 0 || !Array.isArray(answer.unavailable)) return live
  const named = new Set(answer.unavailable.filter((i): i is string => typeof i === 'string'))
  const everyRow = (lists: ShownSessionLists): ShownRow<{ sandbox?: unknown }>[] =>
    [...lists.sessions, ...lists.jobs, ...lists.nonMsfSessions]
  const answered = new Set(everyRow(live).map(instanceOf))
  const keepable = (row: ShownRow<{ sandbox?: unknown }>) =>
    instanceOf(row) !== null && typeof row.listedAt === 'number' && now - row.listedAt < STALE_ROW_MAX_MS
  const keepFrom = new Set<string>()
  for (const row of everyRow(shown)) {
    const instance = instanceOf(row)
    if (instance !== null && keepable(row) && named.has(instance) && !answered.has(instance)) keepFrom.add(instance)
  }
  if (keepFrom.size === 0) return live
  const withKept = <T extends { sandbox?: string }>(before: ShownRow<T>[], listed: ShownRow<T>[]): ShownRow<T>[] => {
    const kept = before
      .filter(row => keepable(row) && keepFrom.has(instanceOf(row) ?? ''))
      .map(row => ({ ...row, staleSince: row.staleSince ?? now }))
    return kept.length ? [...listed, ...kept] : listed
  }
  return {
    sessions: withKept(shown.sessions, live.sessions),
    jobs: withKept(shown.jobs, live.jobs),
    nonMsfSessions: withKept(shown.nonMsfSessions, live.nonMsfSessions),
  }
}

/** `nextSessionLists` over the answer's own shape, for a reader that keeps the last answer (Insights). */
export function withKeptRows(before: SessionsData | undefined, answer: SessionsData, now: number): SessionsData {
  const shown = before
    ? { sessions: before.sessions ?? [], jobs: before.jobs ?? [], nonMsfSessions: before.non_msf_sessions ?? [] }
    : NO_SESSION_ROWS
  const lists = nextSessionLists(shown, answer, now)
  return { ...answer, sessions: lists.sessions, jobs: lists.jobs, non_msf_sessions: lists.nonMsfSessions }
}

/** The answer's busy sandbox instances; none for a missing or malformed list. */
export function busyInstancesOf(answer: { busy?: unknown }): string[] {
  return Array.isArray(answer.busy) ? answer.busy.filter((i): i is string => typeof i === 'string' && i !== '') : []
}

/**
 * Whose rows the lists hold: the account acted as, else the one signed in. It keys the cache, so a
 * kept row never outlives it and an act-as switch never shows the rows read for the other account.
 */
function useSessionsViewerId(): string {
  const user = useContext(AuthContext)?.user
  return user?.actingAs?.id ?? user?.id ?? ''
}

/**
 * What the cache holds for the lists: the rows as shown (each stamped `listedAt`, which the keeping
 * rule reads), and the rows a kill was sent for, by sessionRowKey, hidden until an answer stops
 * listing them. The rows come from the previous answer, so the cache, not a component, is the memory.
 */
interface SessionsCache {
  lists: ShownSessionLists
  unavailableCount: number
  busyInstances: string[]
  killing: { sessions: string[]; jobs: string[] }
}

const NO_SESSIONS: SessionsCache = { lists: NO_SESSION_ROWS, unavailableCount: 0, busyInstances: [], killing: { sessions: [], jobs: [] } }

/** The cache after `answer`, given the one before: rows kept as nextSessionLists says, killed ones hidden. */
function nextSessionsCache(before: SessionsCache, answer: SessionsAnswer, now: number): SessionsCache {
  const listedKeys = (value: unknown) =>
    new Set(Array.isArray(value) ? value.map(r => sessionRowKey(r as { id: number | string; sandbox?: string | null })) : [])
  const liveSessions = listedKeys(answer.sessions)
  const liveJobs = listedKeys(answer.jobs)
  // A kill is pending while the answer still lists its row; one gone from the server is done.
  const killing = {
    sessions: before.killing.sessions.filter(k => liveSessions.has(k)),
    jobs: before.killing.jobs.filter(k => liveJobs.has(k)),
  }
  const lists = nextSessionLists(before.lists, answer, now)
  return {
    lists: {
      ...lists,
      sessions: lists.sessions.filter(s => !killing.sessions.includes(sessionRowKey(s))),
      jobs: lists.jobs.filter(j => !killing.jobs.includes(sessionRowKey(j))),
    },
    unavailableCount: unavailableCountOf(answer),
    busyInstances: busyInstancesOf(answer),
    killing,
  }
}

type Kind = 'sessions' | 'jobs'

/** The cache with a kill sent for `key` (hidden at once), or withdrawn (shown again by the next read). */
function withKill(cache: SessionsCache | undefined, kind: Kind, key: string, pending: boolean): SessionsCache | undefined {
  if (!cache) return cache
  const others = cache.killing[kind].filter(k => k !== key)
  const killing = { ...cache.killing, [kind]: pending ? [...others, key] : others }
  if (!pending) return { ...cache, killing }
  const rows = (cache.lists[kind] as Array<ShownRow<{ id: number | string; sandbox?: string | null }>>).filter(r => sessionRowKey(r) !== key)
  return { ...cache, killing, lists: { ...cache.lists, [kind]: rows } }
}

function sessionsQuery(queryClient: QueryClient, viewer: string) {
  const queryKey = userKeys.agentSessions(viewer)
  return {
    queryKey,
    queryFn: async ({ signal }: { signal: AbortSignal }): Promise<SessionsCache> => {
      const resp = await fetch('/api/agent/sessions', { cache: 'no-store', signal })
      if (!resp.ok) throw await readApiError(resp, 'Failed to fetch sessions')
      const answer: SessionsAnswer = await resp.json()
      // Read once the answer is in: a kill clicked while it was on its way is still hidden.
      return nextSessionsCache(queryClient.getQueryData<SessionsCache>(queryKey) ?? NO_SESSIONS, answer, Date.now())
    },
  }
}

function withoutListedAt<T extends { listedAt?: number }>(row: T): T {
  const shown = { ...row }
  delete shown.listedAt
  return shown
}

/**
 * What the lists show. `listedAt` is new on every answer: left on the rows it would make every poll
 * a new list, and the sessions panel and the page would render each time for nothing (SESS-1).
 */
function shownOf(cache: SessionsCache) {
  return {
    sessions: cache.lists.sessions.map(withoutListedAt),
    jobs: cache.lists.jobs.map(withoutListedAt),
    nonMsfSessions: cache.lists.nonMsfSessions.map(withoutListedAt),
    unavailableCount: cache.unavailableCount,
    busyInstances: cache.busyInstances,
  }
}

const hasRows = (cache: SessionsCache) =>
  cache.lists.sessions.length + cache.lists.jobs.length + cache.lists.nonMsfSessions.length > 0
/** The poll while no session is listed: a session the agent opens shows within this, or at its tool's end. */
export const SESSIONS_IDLE_POLL_MS = 10_000
const IDLE_POLL = liveRefetchInterval(hasRows, SESSIONS_IDLE_POLL_MS)

/**
 * After an agent tool ended (the drawer's socket): it may have opened or closed a shell session, so
 * the lists are read again now instead of at the next poll. Every viewer's key in this tab.
 */
export function invalidateAgentSessions(client: QueryClient): Promise<void> {
  return client.invalidateQueries({ queryKey: [userKeys.agentSessions('')[0]] })
}

/**
 * A kill the Kali console did not run: the session manager answers 200 `{busy: true}` when a running
 * command holds the console past the kill's wait. The session or job is still alive.
 */
async function throwIfConsoleBusy(resp: Response, what: string): Promise<void> {
  const body: unknown = await resp.json().catch(() => null)
  if (body && typeof body === 'object' && (body as { busy?: unknown }).busy === true) {
    throw new ApiError({ reason: `${what}: the Kali console is busy with another command, try again`, status: resp.status, code: 'console_busy' })
  }
}

/**
 * A drive nobody answered in time: the agent's 504 (passed on as 502 with `upstreamStatus` 504) or
 * the webapp's own timeout. The session manager may still run it, so it must not read as "not done".
 */
export function noAnswerInTime(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 504 || err.upstreamStatus === 504)
}

async function driveFailure(resp: Response, fallback: string, noAnswer: string): Promise<ApiError> {
  const err = await readApiError(resp, fallback)
  if (!noAnswerInTime(err)) return err
  return new ApiError({ reason: noAnswer, status: err.status, code: err.code, upstreamStatus: err.upstreamStatus })
}

/** The webapp route of a drive, naming the row's instance when it has one. The id is encoded: it comes from a sandbox. */
function drivePath(kind: 'sessions' | 'jobs', ref: SessionRef, action: 'interact' | 'kill'): string {
  const path = `/api/agent/${kind}/${encodeURIComponent(String(ref.id))}/${action}`
  return ref.sandbox ? `${path}?sandbox=${encodeURIComponent(ref.sandbox)}` : path
}

interface UseActiveSessionsOptions {
  enabled?: boolean
  /** The sessions tab is on screen: read every 3 s. Otherwise 5 s with rows, SESSIONS_IDLE_POLL_MS without. */
  fastPoll?: boolean
}

interface UseActiveSessionsReturn {
  /** A row kept from an earlier answer (its sandbox did not answer) carries `staleSince`. */
  sessions: ShownRow<MsfSession>[]
  jobs: ShownRow<MsfJob>[]
  nonMsfSessions: ShownRow<NonMsfSession>[]
  /** How many sandboxes the agent could not ask: their sessions are missing, but for rows kept from before. */
  unavailableCount: number
  /** The sandbox instances whose console runs a command of the agent now: each sandbox has its own console. */
  busyInstances: string[]
  isLoading: boolean
  error: string | null
  totalCount: number
  /** The person may not use shell sessions (useSessionsAccess): nothing is asked, the lists are empty. */
  refused: boolean
  interactWithSession: (session: number | SessionRef, command: string) => Promise<SessionInteractResult>
  /** Rejects with an ApiError when the kill failed; the row is back in the list by then. */
  killSession: (session: number | SessionRef) => Promise<void>
  /** Rejects with an ApiError when the kill failed; the row is back in the list by then. */
  killJob: (job: number | SessionRef) => Promise<void>
  refetch: () => Promise<void>
}

const FAST_INTERVAL = 3000
const EMPTY_SHOWN = shownOf(NO_SESSIONS)

/**
 * The shell sessions and jobs of every Kali sandbox the viewer may see, one query per viewer
 * (`userKeys.agentSessions`), shared by every reader on the page.
 */
export function useActiveSessions({
  enabled = true,
  fastPoll = false,
}: UseActiveSessionsOptions = {}): UseActiveSessionsReturn {
  const queryClient = useQueryClient()
  const viewer = useSessionsViewerId()
  const access = useSessionsAccess()
  const refused = access === 'refused'
  const active = enabled && access === 'allowed'
  const query = useMemo(() => sessionsQuery(queryClient, viewer), [queryClient, viewer])
  const { queryKey } = query

  const read = useQuery({
    ...query,
    enabled: active,
    ...queryClass.live,
    refetchInterval: fastPoll ? FAST_INTERVAL : IDLE_POLL,
    // The next tick is the retry; a failed read keeps the rows shown and sets the error.
    retry: false,
    select: shownOf,
  })

  // An act-as switch can take agent:sessions away mid-page: the rows read before are not this set's.
  useEffect(() => {
    if (refused) void queryClient.resetQueries({ queryKey, exact: true })
  }, [refused, queryClient, queryKey])

  const readAgain = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey, exact: true })
  }, [queryClient, queryKey])

  const interactWithSession = useCallback(async (session: number | SessionRef, command: string): Promise<SessionInteractResult> => {
    try {
      const resp = await fetch(drivePath('sessions', refOf(session), 'interact'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command }),
      })
      if (!resp.ok) {
        throw await driveFailure(resp, 'Failed to interact with session',
          'No answer in time: the command may still be running in the session; check before sending it again')
      }
      return await resp.json()
    } catch (err) {
      return { busy: false, output: `[ERROR] ${toApiError(err, 'Failed to interact with session').message}` }
    }
  }, [])

  // The row is hidden at once and stays hidden from every later read until the server stops listing
  // it. A failed kill puts the row back (the session is still alive) and rejects, so the caller can
  // say why; it used to stay hidden from every later poll.
  const kill = useCallback(async (kind: Kind, target: number | SessionRef) => {
    const ref = refOf(target)
    const key = sessionRowKey(ref)
    const noun = kind === 'sessions' ? 'session' : 'job'
    queryClient.setQueryData<SessionsCache>(queryKey, prev => withKill(prev, kind, key, true))
    try {
      const resp = await fetch(drivePath(kind, ref, 'kill'), { method: 'POST' })
      if (!resp.ok) {
        throw await driveFailure(resp, `Failed to kill ${noun} ${ref.id}`, kind === 'sessions'
          ? `Session ${ref.id}: no answer in time; the kill may still complete`
          : `Job ${ref.id}: no answer in time; the stop may still complete`)
      }
      await throwIfConsoleBusy(resp, kind === 'sessions' ? `Session ${ref.id} was not killed` : `Job ${ref.id} was not stopped`)
    } catch (err) {
      queryClient.setQueryData<SessionsCache>(queryKey, prev => withKill(prev, kind, key, false))
      await readAgain()
      throw toApiError(err, `Failed to kill ${noun} ${ref.id}`)
    }
  }, [queryClient, queryKey, readAgain])
  const killSession = useCallback((session: number | SessionRef) => kill('sessions', session), [kill])
  const killJob = useCallback((job: number | SessionRef) => kill('jobs', job), [kill])

  const shown = (!refused && read.data) || EMPTY_SHOWN
  const error = !refused && read.error ? toApiError(read.error, 'Failed to fetch sessions').message : null

  return {
    ...shown,
    isLoading: read.isLoading || (enabled && access === 'pending'),
    error,
    totalCount: shown.sessions.length + shown.nonMsfSessions.length,
    refused,
    interactWithSession,
    killSession,
    killJob,
    refetch: readAgain,
  }
}

export default useActiveSessions
