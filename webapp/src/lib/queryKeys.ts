/**
 * Every React Query key, and the freshness class each read picks (UI_LOADING_PERFORMANCE §4.1-4.2).
 *
 * A key is `[resource, scope id, ...detail]`. The resource comes first so a family is one prefix:
 * `invalidateQueries({ queryKey: projectKeys.graph(id) })` reaches every view of that graph, and
 * `projectKeys.table(id)` every table of the project. The project or user id comes second, so
 * another project's or person's answer is never served from the cache; an identity change also
 * clears it all. Resources that were cached before this module keep their keys, so a caller moved
 * onto a factory still shares the cache with one that is not moved yet.
 *
 * Picking a class: spread it into the query, `useQuery({ queryKey, queryFn, ...queryClass.slow })`.
 *
 * No class serves a cached answer as current. The agent, scans, MCP tools, another tab, another
 * person and an administrator all write what these reads show, and this tab hears of none of it, so
 * `slow`, `project` and `heavy` show the cached answer at once and read again in the background on
 * every mount (the observers mounted together share one request), and once stale when the tab is
 * shown again. Their staleTime only spaces those focus reads. `static` is for answers that cannot
 * change while the page lives, `live` is polled, `version` is the server's own hourly cache. A read
 * that sets its own staleTime instead of a class follows the same rule when anyone else writes it.
 *
 * Wave 2 rules: every read is a useQuery keyed from here whose queryFn passes `signal` and throws
 * an ApiError (the retry policy and the 401 pause read its `status`); query data is derived with
 * `select` or useMemo, never copied into state; a mutation that answers the row calls
 * setQueryData, any other invalidates the family. A key missing here is added to its group.
 */
import { partialMatchKey, type QueryClient, type QueryKey, type Updater } from '@tanstack/react-query'

const SECOND = 1_000
const MINUTE = 60 * SECOND

/** The staleTime of each class; `queryClass` is what a read spreads. */
export const STALE_TIME = {
  /** Cannot change while the page lives (whether GVM is installed); the identity change clears it. */
  static: Infinity,
  /** The person's own settings and catalogs, and instance answers an administrator changes. */
  slow: 5 * MINUTE,
  /** A project's rows, which other people and agents also write. */
  project: MINUTE,
  /** Run state: always stale, refreshed by its poll and by the events that push it. */
  live: 0,
  /** Big datasets; a scan completion or a mute invalidates them anyway. */
  heavy: 30 * SECOND,
  /** The update check: the server caches the upstream answer for an hour. */
  version: 60 * MINUTE,
} as const

/** A Live poll while something runs (a scan, an agent turn). */
export const LIVE_ACTIVE_POLL_MS = 5 * SECOND
/** A Live poll while nothing runs: only a start from elsewhere is left to notice. */
export const LIVE_IDLE_POLL_MS = 30 * SECOND

/** The query state a poll's pace reads: its answer and when the server last answered. */
interface PolledState<TData> {
  data: TData | undefined
  dataUpdatedAt?: number
  errorUpdatedAt?: number
  fetchStatus?: string
}

// The shortest wait a late poll is given, so a hidden tab's skipped ticks do not spin.
const POLL_FLOOR_MS = SECOND

/**
 * `refetchInterval` for a poll whose `pace` is counted from the server's last answer, not from the
 * last change to the query. React Query restarts every observer's interval on any update of its
 * query, a `setQueryData` included: a socket that patches a polled list more often than its pace
 * (the drawer's run state) kept that poll from ever firing, so a run started elsewhere went unseen.
 * Each restart now waits only what is left of the pace; a patch keeps `dataUpdatedAt`
 * (`patchQueryData`), so it never counts as an answer.
 */
export function pollFromLastAnswer<TData>(pace: number | ((data: TData | undefined) => number)) {
  return (query: { state: PolledState<TData> }): number => {
    const { data, dataUpdatedAt = 0, errorUpdatedAt = 0, fetchStatus } = query.state
    const ms = typeof pace === 'function' ? pace(data) : pace
    const answeredAt = Math.max(dataUpdatedAt, errorUpdatedAt)
    // A read in flight restarts the interval once more when it answers.
    if (fetchStatus === 'fetching' || answeredAt === 0) return ms
    return Math.max(Math.min(POLL_FLOOR_MS, ms), ms - (Date.now() - answeredAt))
  }
}

/**
 * `setQueryData` for what the tab learnt without asking the server (a socket event, a write's
 * answer merged into a list). Nothing is written when `updater` answers the data it was given, and
 * `dataUpdatedAt` stays the last answer's: a patch is not a read, so it neither makes the query look
 * fresh nor delays a poll (`pollFromLastAnswer`).
 */
export function patchQueryData<T>(client: QueryClient, queryKey: QueryKey, updater: Updater<T | undefined, T | undefined>): void {
  const state = client.getQueryState<T>(queryKey)
  const previous = state?.data
  const next = typeof updater === 'function' ? (updater as (old: T | undefined) => T | undefined)(previous) : updater
  if (next === undefined || next === previous) return
  client.setQueryData<T>(queryKey, next, state?.dataUpdatedAt ? { updatedAt: state.dataUpdatedAt } : undefined)
}

/**
 * `placeholderData` that keeps the previous answer only while the key stays inside `family`: a
 * filter or page change keeps the rows on screen, a switch to another project or table never shows
 * the old one's rows. `family` is the key without the parts that change under the same rows.
 */
export function keepPreviousWithin(family: QueryKey) {
  return <T>(previous: T | undefined, previousQuery: { queryKey: QueryKey } | undefined): T | undefined =>
    previousQuery && partialMatchKey(previousQuery.queryKey, family) ? previous : undefined
}

/**
 * `refetchInterval` for a Live read: 5 s while `isRunning` says work is under way, `idleMs` (30 s
 * unless the read names its own) otherwise, counted from the server's last answer
 * (`pollFromLastAnswer`). It never returns false for a hidden tab: React Query already skips the
 * ticks of a hidden tab, and it re-reads this function only when the query changes, so a false
 * would outlast the tab coming back.
 */
export function liveRefetchInterval<TData>(isRunning: (data: TData) => boolean, idleMs: number = LIVE_IDLE_POLL_MS) {
  return pollFromLastAnswer<TData>((data) => (data !== undefined && isRunning(data) ? LIVE_ACTIVE_POLL_MS : idleMs))
}

/**
 * Whether a mount reads again: always, but for a read that overrides its class's staleTime with
 * Infinity because its answer cannot change (a diff between two fixed versions, a past version).
 */
function rereadOnMount(query: { options: object }): boolean | 'always' {
  const { staleTime } = query.options as { staleTime?: unknown }
  const stale = typeof staleTime === 'function' ? staleTime(query) : staleTime
  return stale === Infinity || stale === 'static' ? true : 'always'
}

/**
 * What `slow`, `project` and `heavy` add: the cached answer at once, read again on every mount and,
 * once stale, when the tab is shown again (the app's default leaves focus reads off).
 */
const REREAD = { refetchOnMount: rereadOnMount, refetchOnWindowFocus: true } as const

/** The options each class adds to a read. */
export const queryClass = {
  // Kept for the session even with no reader: the next mount must not ask again.
  static: { staleTime: STALE_TIME.static, gcTime: Infinity },
  slow: { staleTime: STALE_TIME.slow, ...REREAD },
  project: { staleTime: STALE_TIME.project, ...REREAD },
  // A tab shown again reads at once instead of waiting up to a 30 s tick.
  live: { staleTime: STALE_TIME.live, refetchOnWindowFocus: true },
  version: { staleTime: STALE_TIME.version, gcTime: STALE_TIME.version },
  heavy: (family: QueryKey) => ({ staleTime: STALE_TIME.heavy, placeholderData: keepPreviousWithin(family), ...REREAD }),
} as const

/** The parts of a project's conversation family; `conversation()` is one opened session. */
export type ConversationPart = 'list' | 'running'

export const projectKeys = {
  /** Every person's project list (create, delete, import, share, leave and transfer change them). */
  lists: () => ['projects'] as const,
  /** The projects `userId` sees; null for the list read without one. */
  list: (userId: string | null | undefined) => ['projects', userId ?? null] as const,
  /** The row as GET /api/projects/[id] answers it; every write updates it (useProjectWriteSync). */
  row: (projectId: string) => ['project', projectId] as const,
  /** The person's own access, the revocation signal: polled, never cached long. */
  access: (projectId: string) => ['project-access', projectId] as const,
  /** Every scanner's status; `kind` one scanner's, when a reader needs only that one. */
  scanStatus: (projectId: string, kind?: string) =>
    kind === undefined ? (['scan-status', projectId] as const) : (['scan-status', projectId, kind] as const),
  /** The current graph; `view` a past version id or a named view. */
  graph: (projectId: string, view?: string) =>
    view === undefined ? (['graph', projectId] as const) : (['graph', projectId, view] as const),
  /** The saved login's metadata, never its value. */
  authProfile: (projectId: string) => ['auth-profile', projectId] as const,
  scanVersions: (projectId: string) => ['scanVersions', projectId] as const,
  /** Every table of the project; `table` one table, `params` one page, filter or sort of it. */
  table: (projectId: string, table?: string, params?: unknown) =>
    table === undefined
      ? (['table', projectId] as const)
      : params === undefined
        ? (['table', projectId, table] as const)
        : (['table', projectId, table, params] as const),
  /** The RedZone tables, inside `table` so a scan completion reaches them with the rest. */
  redzone: (projectId: string, slug?: string) => projectKeys.table(projectId, 'redzone', slug),
  /** The project's conversations; `part` the list or the running rows. */
  conversations: (projectId: string, part?: ConversationPart) =>
    part === undefined ? (['conversations', projectId] as const) : (['conversations', projectId, part] as const),
  /** One conversation with its messages, inside the project's family. */
  conversation: (projectId: string, conversationId: string) =>
    ['conversations', projectId, 'detail', conversationId] as const,
  /** One chat's own agent model, by session id, inside the project's family (lib/conversationModel.ts). */
  chatModel: (projectId: string, sessionId: string) =>
    ['conversations', projectId, 'model', sessionId] as const,
  tradecraft: (projectId: string) => ['tradecraft', projectId] as const,
  remediations: (projectId: string, filters?: Record<string, unknown>) =>
    filters === undefined ? (['remediations', projectId] as const) : (['remediations', projectId, filters] as const),
  reports: (projectId: string) => ['reports', projectId] as const,
  /** TrafficMind: `part` the list, facets or one detail, `params` its filters or id. */
  traffic: (projectId: string, part?: string, params?: unknown) =>
    part === undefined
      ? (['traffic', projectId] as const)
      : params === undefined
        ? (['traffic', projectId, part] as const)
        : (['traffic', projectId, part, params] as const),
}

/**
 * Every cached read of `projectId`: each `projectKeys` family (the id second) and the older keys that
 * name it further on (insights, the navigator). What goes when the person loses the project.
 */
export function readsOfProject(projectId: string) {
  return (query: { queryKey: QueryKey }): boolean => query.queryKey.includes(projectId)
}

/** The signed-in (or acted-as) person's own data: the user id is the effective one. */
export const userKeys = {
  settings: (userId: string) => ['user-settings', userId] as const,
  llmProviders: (userId: string) => ['llm-providers', userId] as const,
  /** The model list built from the person's providers. */
  models: (userId: string) => ['models', userId] as const,
  /** The person's Tradecraft resources; a project's switch is `projectKeys.tradecraft`. */
  tradecraft: (userId: string) => ['tradecraft-resources', userId] as const,
  presets: (userId: string) => ['presets', userId] as const,
  attackSkills: (userId: string) => ['attack-skills', userId] as const,
  mcpServers: (userId: string) => ['mcp-servers', userId] as const,
  /** What the person may use; also invalidated on a 403, which can mean it changed. */
  permissions: (userId: string) => ['permissions', userId] as const,
  agentSessions: (userId: string) => ['agent-sessions', userId] as const,
  /** The signed-in person's tunnels (none under act-as), for the graph page's indicator. */
  tunnelStatus: (userId: string) => ['tunnel-status', userId] as const,
  /** Reports across the person's projects. */
  reports: (userId: string) => ['all-reports', userId] as const,
}

/** Reads with no project or user in them: the instance's own answers. */
export const staticKeys = {
  hostIp: () => ['host-ip'] as const,
  gvmAvailable: () => ['gvm-available'] as const,
  passwordPolicy: () => ['password-policy'] as const,
  // Not named after the table: identity.flags.off.test.ts lists every production file that names it.
  instanceConfig: () => ['instance-settings'] as const,
  projectDefaults: () => ['project-defaults'] as const,
  versionCheck: () => ['version-check'] as const,
  systemStats: () => ['system', 'stats'] as const,
  /** The user directory (GET /api/users): the act-as selector, the account and project pages. */
  userDirectory: () => ['users'] as const,
}
