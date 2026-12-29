/**
 * What the project log routes answer (LOGS_MANAGEMENT §7.1, §7.2), for the Logs tab and the routes
 * alike. Pure data: no server import, so the browser imports it too.
 *
 *   GET    /api/projects/[id]/logs                          ProjectLogs
 *   GET    /api/projects/[id]/logs/[group]/[stem]           text/plain; LOG_NEXT_OFFSET_HEADER says where it ends
 *   GET    /api/projects/[id]/logs/[group]/[stem]/download  an attachment (bundle=1: a zip of the entry)
 *   POST   /api/projects/[id]/logs/zip      {ids}           an attachment (application/zip)
 *   DELETE /api/projects/[id]/logs          {ids}           LogsDeleteResult
 *
 * Every field of an entry but its id, size and state is display data read from a file anyone with
 * access to the host can edit (§4.1.3): a screen shows it, nothing decides on it.
 */

/** The core's ten log groups, in the order the tab lists them (CONTRACTS §1). */
export const LOG_GROUPS = [
  'recon', 'partial_recon', 'gvm', 'github_hunt', 'trufflehog', 'supply_chain', 'ai_attack', 'agent', 'triage', 'codefix',
] as const
export type CoreLogGroup = (typeof LOG_GROUPS)[number]
/** One of the ten, or a Core plugin's (groups.ts knows which exist). */
export type LogGroup = CoreLogGroup | (string & {})

/** Those of the ten the orchestrator's archive writes, one container run per entry. */
export const SCAN_LOG_GROUPS: readonly CoreLogGroup[] = LOG_GROUPS.slice(0, 7)

export const LOG_STATUSES = ['running', 'completed', 'failed', 'stopped', 'interrupted', 'unavailable'] as const
export type LogStatus = (typeof LOG_STATUSES)[number]

/**
 * A scan's Verbose / Debug detail: none kept, kept but not redacted yet (not served), redacted, or
 * over the size cap (never served; a bundle carries a note saying why).
 */
export type LogDetail = 'none' | 'raw' | 'redacted' | 'oversize'

/** Why one id of a delete was not deleted: `log_in_use` also covers a chat whose agent run is going on. */
export const LOG_REFUSAL_REASONS = ['log_in_use', 'not_found', 'invalid_id', 'io_error'] as const
export type LogRefusalReason = (typeof LOG_REFUSAL_REASONS)[number]

/** The most ids one zip or delete takes (the orchestrator's own bound). */
export const MAX_LOG_IDS = 500
/** `?tail=` takes at most this many lines. */
export const MAX_TAIL_LINES = 5000
/** `?limit=` takes at most this many bytes. */
export const MAX_CONTENT_BYTES = 2 * 1024 * 1024
/** The content answer's header: the byte offset its text ends at, the next `?offset=` of a tail. */
export const LOG_NEXT_OFFSET_HEADER = 'X-Log-Next-Offset'

export interface LogEntry {
  /** `<group>/<stem>`: the id the zip and the delete take, and the deep link's `log=`. */
  id: string
  group: LogGroup
  stem: string
  /** Every file of the entry together (its log, rotations, meta and detail). */
  bytes: number
  /** Still being written: a scan whose container runs, or a chat whose agent run is going on. Not deletable. */
  inUse: boolean
  /** Stored gzipped (a finished scan entry past its compression age). */
  compressed: boolean
  detail: LogDetail
  /** Null when unknown (no meta, or a value outside LOG_STATUSES). A chat is `running` while its agent runs. */
  status: LogStatus | null
  /** The logging level the entry was written at (`normal`, `verbose`, `debug`), as its meta says. */
  level: string | null
  /** ISO 8601 UTC. */
  startedAt: string | null
  finishedAt: string | null
  lines: number | null
  /** The writer stopped at its size cap. */
  truncated: boolean
  exitCode: number | null
  /** The scan kind the meta names (for a scan group, normally the group). */
  kind: string | null
  /** The scan's run id (recon, partial recon, AI attack; TruffleHog's source). */
  runId: string | null
  /**
   * Who ran it, by name, only when they are the project's owner or a collaborator on it; else null ("—").
   * A chat's author; for a chat reassigned from a deleted account, "<their name> (account deleted)".
   */
  by: string | null
  /** A chat's title, or the remediation a CodeFix session worked on. */
  title: string | null
  /** The chat this entry logs (agent only). */
  conversationId: string | null
  /** The triage run this entry logs, when its row is in this project (triage only). */
  triageRunId: string | null
  /** The remediation this entry worked on, when its row is in this project (CodeFix only). */
  remediationId: string | null
}

export interface ProjectLogs {
  projectId: string
  /** Whether new scan logs are being saved (the orchestrator's archive runs). */
  available: boolean
  /** Every byte the project's logs take on disk, entries the caller may not read included. */
  usageBytes: number
  /** Only the entries the caller may read. */
  entries: LogEntry[]
}

export interface LogRefusal {
  id: string
  reason: LogRefusalReason
}

export interface LogsDeleteResult {
  deleted: string[]
  refused: LogRefusal[]
}
