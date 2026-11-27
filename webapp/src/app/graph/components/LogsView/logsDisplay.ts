/**
 * What the Logs tab shows of an entry, the routes it calls, and the id a deep link names
 * (LOGS_MANAGEMENT §7.3). Every field formatted here is display data: it comes from a meta file
 * anyone with access to the host can edit (§4.1.3), so nothing here decides anything.
 */
import { LOG_GROUPS, type LogDetail, type LogEntry, type LogGroup, type LogStatus } from '@/lib/logs/types'

export const GROUP_LABELS: Readonly<Record<LogGroup, string>> = {
  recon: 'Recon',
  partial_recon: 'Partial recon',
  gvm: 'GVM',
  github_hunt: 'GitHub hunt',
  trufflehog: 'TruffleHog',
  supply_chain: 'Supply chain',
  ai_attack: 'AI attack',
  agent: 'Agent',
  triage: 'Triage',
  codefix: 'CodeFix',
}

export const STATUS_LABELS: Readonly<Record<LogStatus, string>> = {
  running: 'Live',
  completed: 'Done',
  failed: 'Failed',
  stopped: 'Stopped',
  interrupted: 'Interrupted',
  unavailable: 'Unavailable',
}

/** What the viewer says of a scan's Verbose / Debug detail; nothing when none was kept. */
export const DETAIL_LABELS: Readonly<Record<LogDetail, string | null>> = {
  none: null,
  raw: 'Verbose / Debug detail kept, not redacted yet: the .zip download leaves it out until it is.',
  redacted: 'Verbose / Debug detail kept and redacted: the .zip download includes it.',
  oversize: 'Verbose / Debug detail over the size cap, not served: the .zip download carries a note saying why.',
}

// lib/logs/ids.ts holds the same rule, but it imports node:crypto, which a browser bundle cannot.
const STEM = /^[A-Za-z0-9_-]{1,160}$/
const GROUPS: ReadonlySet<string> = new Set(LOG_GROUPS)

/** A deep link's `log=<group>/<stem>`, or null when it is not one (the tab then just opens). */
export function parseLogParam(raw: string | null | undefined): string | null {
  if (!raw) return null
  const parts = raw.split('/')
  return parts.length === 2 && GROUPS.has(parts[0]) && STEM.test(parts[1]) ? raw : null
}

/** Still being written: the list polls while one is, and the viewer follows it. */
export function isEntryLive(entry: Pick<LogEntry, 'inUse' | 'status'>): boolean {
  return entry.inUse || entry.status === 'running'
}

export const logsUrl = (projectId: string): string => `/api/projects/${encodeURIComponent(projectId)}/logs`

export const entryUrl = (projectId: string, entry: Pick<LogEntry, 'group' | 'stem'>): string =>
  `${logsUrl(projectId)}/${encodeURIComponent(entry.group)}/${encodeURIComponent(entry.stem)}`

/** The project's folder under the host's logs folder (D8), as the tab offers it to copy. */
export const projectDiskPath = (projectId: string): string => `logs/projects/${projectId}/`

/** The file the entry's text is in, under the host's logs folder (CONTRACTS §1). */
export function entryDiskPath(projectId: string, entry: Pick<LogEntry, 'group' | 'stem' | 'compressed'>): string {
  if (entry.group === 'agent') return `${projectDiskPath(projectId)}agent/${entry.stem}/session.log`
  return `${projectDiskPath(projectId)}${entry.group}/${entry.stem}.log${entry.compressed ? '.gz' : ''}`
}

const KB = 1024
const UNITS = ['KB', 'MB', 'GB', 'TB']

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < KB) return `${bytes} B`
  let value = bytes / KB
  let unit = 0
  while (value >= KB && unit < UNITS.length - 1) {
    value /= KB
    unit++
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${UNITS[unit]}`
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—'
  const seconds = Math.round(ms / 1000)
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m`
  return `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, '0')}m`
}

/** How long the run took; '—' while it runs, or when either end is unknown. */
export function entryDuration(entry: LogEntry): string {
  if (isEntryLive(entry) || !entry.startedAt || !entry.finishedAt) return '—'
  return formatDuration(Date.parse(entry.finishedAt) - Date.parse(entry.startedAt))
}

const STARTED = new Intl.DateTimeFormat(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })

export function formatStarted(iso: string | null): string {
  const time = iso ? Date.parse(iso) : NaN
  return Number.isNaN(time) ? '—' : STARTED.format(time)
}

/** Milliseconds since the epoch, or null when the start is unknown or unreadable. */
export function startedTime(entry: Pick<LogEntry, 'startedAt'>): number | null {
  const time = entry.startedAt ? Date.parse(entry.startedAt) : NaN
  return Number.isNaN(time) ? null : time
}

/** Newest first, an entry with no known start last, ties by id: the list route's own order. */
export function compareNewestFirst(a: LogEntry, b: LogEntry): number {
  const ta = startedTime(a) ?? -Infinity
  const tb = startedTime(b) ?? -Infinity
  if (ta !== tb) return tb > ta ? 1 : -1
  return b.id.localeCompare(a.id)
}

export type TimeWindow = '24h' | '7d' | '30d' | 'all'

export const TIME_WINDOWS: readonly { value: TimeWindow; label: string; ms: number | null }[] = [
  { value: 'all', label: 'Any time', ms: null },
  { value: '24h', label: 'Last 24 hours', ms: 24 * 3_600_000 },
  { value: '7d', label: 'Last 7 days', ms: 7 * 24 * 3_600_000 },
  { value: '30d', label: 'Last 30 days', ms: 30 * 24 * 3_600_000 },
]

/** Whether the entry started within `window` of `now`; an unknown start is only in "Any time". */
export function withinWindow(entry: LogEntry, window: TimeWindow, now: number): boolean {
  const span = TIME_WINDOWS.find((w) => w.value === window)?.ms ?? null
  if (span === null) return true
  const started = startedTime(entry)
  return started !== null && started >= now - span
}

// Writers name files `<UTC stamp>_<rest>` (CONTRACTS §1).
const STAMP_PREFIX = /^\d{8}T\d{6}Z_/
// The filter every writer applies to a filename part (the agent's PerSessionRoutingHandler._SAFE).
const safePart = (value: string): string => value.replace(/[^A-Za-z0-9_-]/g, '')
const short = (id: string): string => (id.length > 8 ? id.slice(0, 8) : id)

/** The run / chat column: a chat's title, the tool and run of a scan, else the run's id. */
export function runLabel(entry: LogEntry): string {
  const rest = entry.stem.replace(STAMP_PREFIX, '')
  switch (entry.group) {
    case 'agent':
      return entry.title ? `"${entry.title}"` : 'Untitled chat'
    case 'codefix':
      return entry.title ?? `CodeFix · ${short(rest)}`
    case 'recon':
      return `Full · ${short(entry.runId ?? rest)}`
    case 'partial_recon':
    case 'ai_attack': {
      // `<tool>_<runId>`: the meta names the run, so what precedes it is the tool.
      const suffix = entry.runId ? `_${safePart(entry.runId)}` : ''
      const tool = suffix && rest.endsWith(suffix) ? rest.slice(0, -suffix.length) : ''
      return tool && entry.runId ? `${tool} · ${short(entry.runId)}` : short(rest)
    }
    case 'trufflehog': {
      // `<source>_<logId>`, the source being the meta's run_id.
      const prefix = entry.runId ? `${safePart(entry.runId)}_` : ''
      const logId = prefix && rest.startsWith(prefix) ? rest.slice(prefix.length) : ''
      return logId && entry.runId ? `${entry.runId} · ${short(logId)}` : short(rest)
    }
    default:
      return `Run · ${short(rest)}`
  }
}
