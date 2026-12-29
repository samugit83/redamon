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
 * threw. `logsFailure` turns any of these into the `{code, status?}` a caller reports, and
 * `logsErrorResponse` into a route's answer.
 *
 * The content, download and zip calls hand back the orchestrator's streaming answer. They wait at
 * most 30 s for its headers (a hung orchestrator), then the body streams for as long as the browser
 * keeps the request: the signal a route passes is its own request's, so a browser that leaves closes
 * the orchestrator's generator.
 *
 * Server-side only.
 */
import { NextResponse } from 'next/server'
import { orchestratorFetch } from '@/lib/orchestrator'
import { upstreamFailure, upstreamFailureResponse } from '@/lib/routeErrors'
import { logId, type ContentRange } from './ids'
import { LOG_REFUSAL_REASONS, type LogDetail, type LogGroup, type LogRefusal, type LogsDeleteResult } from './types'

const CONTRACT_CODES: ReadonlySet<string> = new Set(['invalid_id', 'not_found', 'log_in_use', 'logs_unavailable'])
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

/** DELETE /logs/projects/{pid}/plugin-groups/{group}: a Core plugin's log group, also of one no longer installed. */
export async function deletePluginLogGroup(projectId: string, group: string): Promise<{ removed: boolean }> {
  const res = await orchestratorFetch(projectUrl(projectId, 'plugin-groups', group), request('DELETE'))
  const body = await answer(res)
  if (body.success !== true || typeof body.removed !== 'boolean') throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  return { removed: body.removed }
}

/** What a caller reports for a failed call: the contract's code and status, or `orchestrator_unreachable` / `orchestrator_timeout`. */
export function logsFailure(err: unknown): { code: string; status?: number } {
  if (err instanceof OrchestratorLogsError) return err.status === null ? { code: err.code } : { code: err.code, status: err.status }
  return { code: upstreamFailure('orchestrator', err, '').body.code }
}

/** One entry of a project's list, as the orchestrator found it on disk. `meta` is display data only. */
export interface OrchestratorLogEntry {
  id: string
  group: LogGroup
  stem: string
  bytes: number
  inUse: boolean
  compressed: boolean
  detail: LogDetail
  meta: Record<string, unknown> | null
}

export interface OrchestratorLogList {
  available: boolean
  usageBytes: number
  entries: OrchestratorLogEntry[]
}

const DETAILS: ReadonlySet<string> = new Set(['none', 'raw', 'redacted', 'oversize'])
const REFUSAL_REASONS: ReadonlySet<string> = new Set(LOG_REFUSAL_REASONS)
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
const isObject = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v)

// An entry the contract would not name (a bad id, a group this instance does not have) can be neither read nor
// deleted, so it is left out rather than failing the whole list.
function listedEntry(raw: unknown): OrchestratorLogEntry | null {
  if (!isObject(raw)) return null
  const id = logId(raw.group, raw.stem)
  if (!id || raw.id !== id.id || !isCount(raw.bytes)) return null
  return {
    id: id.id, group: id.group, stem: id.stem, bytes: raw.bytes,
    inUse: raw.in_use === true,
    compressed: raw.compressed === true,
    detail: typeof raw.detail === 'string' && DETAILS.has(raw.detail) ? raw.detail as LogDetail : 'none',
    meta: isObject(raw.meta) ? raw.meta : null,
  }
}

/** GET /logs/projects/{pid}: every entry of the project, all groups, and its usage. */
export async function listProjectLogs(projectId: string): Promise<OrchestratorLogList> {
  const res = await orchestratorFetch(projectUrl(projectId), request('GET'))
  const body = await answer(res)
  if (typeof body.available !== 'boolean' || !isCount(body.usage_bytes) || !Array.isArray(body.entries)) {
    throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  }
  const entries = body.entries.map(listedEntry).filter((e): e is OrchestratorLogEntry => e !== null)
  return { available: body.available, usageBytes: body.usage_bytes, entries }
}

const HEADER_TIMEOUT_MS = 30_000

/** A streaming call: the orchestrator's answer once its headers came, or the error its status calls for. */
async function streaming(url: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
  const headerTimer = new AbortController()
  const timer = setTimeout(
    () => headerTimer.abort(new DOMException('The orchestrator did not answer in time', 'TimeoutError')),
    HEADER_TIMEOUT_MS,
  )
  let res: Response
  try {
    res = await orchestratorFetch(url, { ...init, signal: signal ? AbortSignal.any([signal, headerTimer.signal]) : headerTimer.signal })
  } finally {
    clearTimeout(timer)
  }
  if (!res.ok) throw await failure(res)
  return res
}

/** GET /logs/projects/{pid}/{group}/{stem}/content: the text, `X-Log-Next-Offset` saying where it ends. */
export async function openLogContent(
  projectId: string, group: string, stem: string, range: ContentRange, signal?: AbortSignal,
): Promise<Response> {
  const query = new URLSearchParams()
  if ('tail' in range) query.set('tail', String(range.tail))
  else {
    if (range.offset !== undefined) query.set('offset', String(range.offset))
    if (range.limit !== undefined) query.set('limit', String(range.limit))
  }
  const qs = query.toString()
  return streaming(`${projectUrl(projectId, group, stem, 'content')}${qs ? `?${qs}` : ''}`, request('GET'), signal)
}

/** GET /logs/projects/{pid}/{group}/{stem}/download: the stored log, or with `bundle` a zip of the entry. */
export async function openLogDownload(
  projectId: string, group: string, stem: string, bundle: boolean, signal?: AbortSignal,
): Promise<Response> {
  return streaming(`${projectUrl(projectId, group, stem, 'download')}?bundle=${bundle ? 1 : 0}`, request('GET'), signal)
}

const jsonBody = (method: string, body: unknown): RequestInit => ({
  ...request(method), headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
})

/** POST /logs/projects/{pid}/zip: one streamed zip of `ids`; an id that does not exist fails it before any byte. */
export async function openLogsZip(projectId: string, ids: readonly string[], signal?: AbortSignal): Promise<Response> {
  return streaming(projectUrl(projectId, 'zip'), jsonBody('POST', { ids }), signal)
}

// Up to 500 entries, each removed under its lock: more than the 30 s a read gets.
const DELETE_TIMEOUT_MS = 120_000

/** DELETE /logs/projects/{pid}/entries: what was deleted and why each other id was not. */
export async function deleteLogEntries(projectId: string, ids: readonly string[]): Promise<LogsDeleteResult> {
  const res = await orchestratorFetch(projectUrl(projectId, 'entries'), jsonBody('DELETE', { ids }), { timeoutMs: DELETE_TIMEOUT_MS })
  const body = await answer(res)
  const refusal = (r: unknown): r is LogRefusal => isObject(r) && typeof r.id === 'string' && typeof r.reason === 'string' && REFUSAL_REASONS.has(r.reason)
  if (!Array.isArray(body.deleted) || !body.deleted.every((d) => typeof d === 'string')
    || !Array.isArray(body.refused) || !body.refused.every(refusal)) {
    throw new OrchestratorLogsError(res.status, BAD_ANSWER)
  }
  return {
    deleted: body.deleted as string[],
    refused: (body.refused as LogRefusal[]).map(({ id, reason }) => ({ id, reason })),
  }
}

/**
 * The answer for an entry that does not exist and for an entry the caller may not read alike, so a
 * reader cannot tell another person's chat log from no log.
 */
export function logNotFound(): NextResponse {
  return NextResponse.json({ error: 'Log not found', code: 'not_found' }, { status: 404 })
}

export function invalidLogId(): NextResponse {
  return NextResponse.json({ error: 'Invalid log id', code: 'invalid_id' }, { status: 400 })
}

/**
 * A route's answer for a failed call: the contract's 404 and 400 as themselves, the archive
 * unavailable as 503 `logs_unavailable`, any other answer of the orchestrator 502 with its code
 * (never its text), and an orchestrator that never answered `orchestrator_unreachable` (503) or
 * `orchestrator_timeout` (504).
 */
export function logsErrorResponse(err: unknown, message: string): NextResponse {
  if (!(err instanceof OrchestratorLogsError)) return upstreamFailureResponse('orchestrator', err, message)
  if (err.code === 'not_found') return logNotFound()
  if (err.code === 'invalid_id') return invalidLogId()
  console.error(`${message}: ${err.message}`)
  return NextResponse.json(
    { error: message, code: err.code, upstreamStatus: err.status },
    { status: err.code === 'logs_unavailable' ? 503 : 502 },
  )
}
