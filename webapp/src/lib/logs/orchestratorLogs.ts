/**
 * The webapp's client for the recon orchestrator's log file service (the `/logs/...` routes,
 * LOGS_MANAGEMENT §6), through `orchestratorFetch`, which adds the orchestrator key and its default
 * abort timeout, so a hung orchestrator cannot hang a teardown or a route.
 *
 * Only the orchestrator resolves an id to a path (§4.5): ids go out as the caller holds them, each
 * URL-encoded into a segment of its own, and the orchestrator checks each against its pattern.
 *
 * A non-2xx answer throws `OrchestratorLogsError` with the orchestrator's status and the contract's
 * code (`invalid_id`, `not_found`, `logs_unavailable`); any other error body is
 * `orchestrator_error`, never the body's text, which can quote a traceback. A 2xx outside the
 * contract is `orchestrator_bad_answer`. An orchestrator that never answered throws what fetch
 * threw. `logsFailure` turns any of these into the `{code, status?}` a caller reports.
 *
 * Server-side only.
 */
import { orchestratorFetch } from '@/lib/orchestrator'
import { upstreamFailure } from '@/lib/routeErrors'

const CONTRACT_CODES: ReadonlySet<string> = new Set(['invalid_id', 'not_found', 'logs_unavailable'])
export const ORCHESTRATOR_ERROR = 'orchestrator_error'
export const BAD_ANSWER = 'orchestrator_bad_answer'

export class OrchestratorLogsError extends Error {
  /** `status` is the orchestrator's HTTP status, or null when the call was refused before it was sent. */
  constructor(readonly status: number | null, readonly code: string) {
    super(`orchestrator logs ${code} (${status ?? 'not sent'})`)
    this.name = 'OrchestratorLogsError'
  }
}

type Json = Record<string, unknown>

function base(): string {
  return process.env.RECON_ORCHESTRATOR_URL || 'http://localhost:8010'
}

// fetch collapses a `.` or `..` segment (and `%2e%2e`) before sending, so the orchestrator never sees
// it: a session id of `..` would turn a session delete into a delete of the project's whole tree.
function segment(id: string): string {
  if (id === '' || id === '.' || id === '..') throw new OrchestratorLogsError(null, 'invalid_id')
  return encodeURIComponent(id)
}

/** `{base}/logs/projects/{pid}[/{part}...]`. */
function projectUrl(projectId: string, ...parts: string[]): string {
  return `${base()}/logs/projects/${[projectId, ...parts].map(segment).join('/')}`
}

// A redirect is never part of the contract; following a trailing-slash 307 could land a delete on a
// wider route than the one asked.
const request = (method: string): RequestInit => ({ method, redirect: 'manual' })

async function failure(res: Response): Promise<OrchestratorLogsError> {
  const body = await res.json().catch(() => null)
  const detail = body && typeof body === 'object' ? (body as Json).detail : undefined
  return new OrchestratorLogsError(res.status, typeof detail === 'string' && CONTRACT_CODES.has(detail) ? detail : ORCHESTRATOR_ERROR)
}

/** The answer's JSON object, or the error its status or shape calls for. */
async function answer(res: Response): Promise<Json> {
  if (!res.ok) throw await failure(res)
  const body = await res.json().catch(() => null)
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  return body as Json
}

export interface ProjectLogsDeleted {
  removed: boolean
  bytes: number
}

/** DELETE /logs/projects/{pid} (the project teardown): the orchestrator untracks the project's containers, then removes its tree. */
export async function deleteProjectLogs(projectId: string): Promise<ProjectLogsDeleted> {
  const res = await orchestratorFetch(projectUrl(projectId), request('DELETE'))
  const body = await answer(res)
  if (body.success !== true || typeof body.removed !== 'boolean' || typeof body.bytes !== 'number') {
    throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  }
  return { removed: body.removed, bytes: body.bytes }
}

/** DELETE /logs/projects/{pid}/agent/{session} (a conversation delete). A folder already gone is `removed: false`. */
export async function deleteSessionLogs(projectId: string, sessionId: string): Promise<{ removed: boolean }> {
  const res = await orchestratorFetch(projectUrl(projectId, 'agent', sessionId), request('DELETE'))
  const body = await answer(res)
  if (body.success !== true || typeof body.removed !== 'boolean') throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  return { removed: body.removed }
}

/** What a caller reports for a failed call: the contract's code and status, or `orchestrator_unreachable` / `orchestrator_timeout`. */
export function logsFailure(err: unknown): { code: string; status?: number } {
  if (err instanceof OrchestratorLogsError) return err.status === null ? { code: err.code } : { code: err.code, status: err.status }
  return { code: upstreamFailure('orchestrator', err, '').body.code }
}
