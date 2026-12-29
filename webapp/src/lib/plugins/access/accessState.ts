/**
 * How far a private plugin's access reaches, from what is on record. Pure, and computed at every
 * read: nothing stores the state, and no state removes, deletes or stops anything by itself.
 *
 *   active → ending (the last 30 days) → [the key ends, or GitHub refuses it] → grace (14 days) → locked
 *
 * The clock can't be moved back to regain access: the record keeps GitHub's own latest time, and a
 * clock more than a day behind it counts as past the end date.
 */
const DAY_MS = 86_400_000
export const ENDING_DAYS = 30
export const GRACE_DAYS = 14
const CLOCK_TOLERANCE_MS = DAY_MS
const SILENT_AFTER_MS = 7 * DAY_MS

export type AccessState = 'active' | 'ending' | 'grace' | 'locked'

/** The columns of an install that decide its access (CorePluginInstall). */
export interface AccessRecord {
  access: string
  accessKeyId: string | null
  endDate: Date | null
  accessEndedAt: Date | null
  lastCheckResult: string | null
  latestSeenAt: Date | null
}

export interface AccessView {
  state: AccessState
  /** When access ends or ended: the key's end date, or the day GitHub first refused it if that came first. */
  endsAt: Date | null
  /** The end of grace, when new work stops. */
  locksAt: Date | null
  /** GitHub refused the key before its end date: it "no longer works", rather than having ended. */
  refusedEarly: boolean
  /** More than 7 days without an answer from GitHub: since when, or `never`. Null while checks work. */
  uncheckedSince: Date | 'never' | null
}

const plus = (date: Date, ms: number) => new Date(date.getTime() + ms)
const later = (a: Date, b: Date) => (a > b ? a : b)

function unchecked({ lastCheckResult, latestSeenAt }: AccessRecord, now: Date): AccessView['uncheckedSince'] {
  if (lastCheckResult !== 'unknown') return null
  if (latestSeenAt === null) return 'never'
  return now.getTime() - latestSeenAt.getTime() > SILENT_AFTER_MS ? latestSeenAt : null
}

export function accessState(record: AccessRecord, now: Date): AccessView {
  if (record.access === 'public') return { state: 'active', endsAt: null, locksAt: null, refusedEarly: false, uncheckedSince: null }

  const { accessKeyId, endDate, accessEndedAt, latestSeenAt } = record
  const uncheckedSince = unchecked(record, now)
  // A private plugin without a key, or an access value this version doesn't know, opens nothing.
  if (record.access !== 'private' || accessKeyId === null || endDate === null) {
    return { state: 'locked', endsAt: endDate, locksAt: null, refusedEarly: false, uncheckedSince }
  }

  const refusedEarly = accessEndedAt !== null && accessEndedAt < endDate
  const endsAt = refusedEarly ? accessEndedAt : endDate
  const locksAt = plus(endsAt, GRACE_DAYS * DAY_MS)
  const clockIsBehind = latestSeenAt !== null && latestSeenAt.getTime() - now.getTime() > CLOCK_TOLERANCE_MS
  const at = clockIsBehind ? later(latestSeenAt, endsAt) : now
  const state = at >= locksAt ? 'locked' : at >= endsAt ? 'grace' : at >= plus(endsAt, -ENDING_DAYS * DAY_MS) ? 'ending' : 'active'
  return { state, endsAt, locksAt, refusedEarly, uncheckedSince }
}

/**
 * Since when no new work starts, or null while it does. What began before that moment may finish.
 * A lock whose moment nothing on record tells counts from always.
 */
export function lockedSince(record: AccessRecord & { lockedAt: Date | null }, now: Date): Date | null {
  const { state, locksAt } = accessState(record, now)
  if (state !== 'locked') return null
  const known = [locksAt, record.lockedAt].filter((d): d is Date => d !== null && d <= now)
  return known.reduce((a, b) => (a < b ? a : b), known[0] ?? new Date(0))
}

/** Whether access has ended, still in grace or locked. */
export const hasEnded = (record: AccessRecord, now: Date): boolean => ['grace', 'locked'].includes(accessState(record, now).state)

/** Whether new work may start. What already runs is never asked. */
export function allowsNewWork(state: AccessState): boolean {
  return state !== 'locked'
}
