/**
 * Log ids, route keys and the other values a log route takes from the browser (CONTRACTS §1,
 * LOGS_MANAGEMENT §4.5). A route checks every one here before any orchestrator call, so a malformed
 * one never leaves the webapp; the orchestrator checks them again, and only it turns an id into a
 * path.
 *
 * Server-side only (node:crypto).
 */
import { createHash } from 'node:crypto'
import { LOG_GROUPS, MAX_CONTENT_BYTES, MAX_LOG_IDS, MAX_TAIL_LINES, type LogGroup } from './types'

const STEM = /^[A-Za-z0-9_-]{1,160}$/
const SAFE_KEY = /^[A-Za-z0-9_-]{1,120}$/
const HASHED = 'h--'
const GROUPS: ReadonlySet<string> = new Set(LOG_GROUPS)

export interface LogId {
  group: LogGroup
  stem: string
  /** `<group>/<stem>`. */
  id: string
}

export function isLogGroup(value: unknown): value is LogGroup {
  return typeof value === 'string' && GROUPS.has(value)
}

export function isLogStem(value: unknown): value is string {
  return typeof value === 'string' && STEM.test(value)
}

/** The id of `group` and `stem`, or null when either fails its pattern. */
export function logId(group: unknown, stem: unknown): LogId | null {
  return isLogGroup(group) && isLogStem(stem) ? { group, stem, id: `${group}/${stem}` } : null
}

/** `<group>/<stem>` parsed, or null: exactly one `/`, one of the ten groups, a stem of its pattern. */
export function parseLogId(raw: unknown): LogId | null {
  if (typeof raw !== 'string') return null
  const parts = raw.split('/')
  return parts.length === 2 ? logId(parts[0], parts[1]) : null
}

/**
 * The folder (or stem part) a chat session id, a Triage log id or a CodeFix session id is written
 * under: the agent, the orchestrator and this function apply exactly this rule. It is injective (a
 * safe id is itself; anything else, a safe id that starts with the hash prefix included, is the
 * prefix and the first 40 hex of its SHA-256), so two sessions never share a folder. It is never
 * reversed: whoever holds the raw id (the database) computes the key.
 */
export function routeKey(raw: string): string {
  if (SAFE_KEY.test(raw) && !raw.startsWith(HASHED)) return raw
  return HASHED + createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 40)
}

/** Whether `stem` is a hashed key: only a full scan of the readable sessions can find its owner. */
export function isHashedKey(stem: string): boolean {
  return stem.startsWith(HASHED)
}

// No contract id is longer (group, `/`, a 160-character stem).
const MAX_ID_LENGTH = 200

/** A body's `ids`: 1 to MAX_LOG_IDS strings, each once, in their order; else null. Each is not parsed yet. */
export function requestedIds(raw: unknown): string[] | null {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LOG_IDS) return null
  if (!raw.every((v) => typeof v === 'string' && v.length <= MAX_ID_LENGTH)) return null
  return [...new Set(raw as string[])]
}

export type ContentRange = { tail: number } | { offset?: number; limit?: number }

const DIGITS = /^\d{1,16}$/

function bounded(raw: string | null, min: number, max: number): number | null | undefined {
  if (raw === null || raw === '') return undefined
  if (!DIGITS.test(raw)) return null
  const n = Number(raw)
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null
}

/**
 * The content route's query: `tail` (1-5000 lines) alone, or `offset` (from 0) and `limit`
 * (1 byte to 2 MB), the orchestrator's bounds; `{invalid}` names the first parameter out of them.
 */
export function parseContentRange(query: URLSearchParams): ContentRange | { invalid: 'tail' | 'offset' | 'limit' } {
  const tail = bounded(query.get('tail'), 1, MAX_TAIL_LINES)
  const offset = bounded(query.get('offset'), 0, Number.MAX_SAFE_INTEGER)
  const limit = bounded(query.get('limit'), 1, MAX_CONTENT_BYTES)
  if (tail === null) return { invalid: 'tail' }
  if (offset === null) return { invalid: 'offset' }
  if (limit === null) return { invalid: 'limit' }
  if (tail !== undefined) return offset === undefined && limit === undefined ? { tail } : { invalid: 'tail' }
  return { ...(offset !== undefined ? { offset } : {}), ...(limit !== undefined ? { limit } : {}) }
}
