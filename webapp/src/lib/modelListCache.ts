/**
 * The model list POST /api/models answers, kept per person for five minutes (SET-1, P3-4). A
 * listing asks every provider of the person through the agent, seconds each, and every picker of
 * every page asked again.
 *
 * - An entry belongs to one effective person (the act-as target under act-as): no lookup crosses
 *   accounts, and `forgetModelLists` drops every entry of one account.
 * - It is served only for the same fingerprint: the ids and update times of the provider rows the
 *   request read, own and instance. A provider added, edited (a rotated key moves `updatedAt`) or
 *   removed, or an instance provider assigned or withdrawn, is a new fingerprint, so a list built
 *   on the old rows is never served again; the provider routes also drop the account's entries.
 * - It never holds a key: the fingerprint is ids and times, the value the agent's model groups.
 * - Single flight: a request that meets a listing in flight for the same person and fingerprint
 *   waits for it instead of asking the agent again, and shares its failure.
 * - A failure is not kept: the next request asks again.
 */

export const MODEL_LIST_TTL_MS = 5 * 60_000
// One entry per person and mode; the oldest goes first past this.
const MAX_ENTRIES = 500

interface Entry<T> {
  fingerprint: string
  expiresAt: number
  value: T
}

interface Flight<T> {
  fingerprint: string
  promise: Promise<T>
}

const entries = new Map<string, Entry<unknown>>()
const flights = new Map<string, Flight<unknown>>()
// Bumped by forgetModelLists: a listing that started before a provider change never stores.
const generations = new Map<string, number>()

const SEPARATOR = '\u0000'
const entryKey = (userId: string, scope: string) => `${userId}${SEPARATOR}${scope}`

function timeOf(value: unknown): string {
  if (value instanceof Date) return String(value.getTime())
  return value === undefined || value === null ? '' : String(value)
}

/** What a list was built from: each row's id and update time, never another column. */
export function modelListFingerprint(rows: ReadonlyArray<{ id?: unknown; updatedAt?: unknown }>): string {
  return rows.map((r) => `${String(r.id ?? '')}@${timeOf(r.updatedAt)}`).join(',')
}

/**
 * The list for `userId` in `scope` (what the request asked: its own providers, the instance ones
 * alone, the agent's environment), from the cache when `fingerprint` matches and the entry is
 * fresh, else from `load`, which runs once for every request that arrives while it runs.
 */
export async function cachedModelList<T>(
  userId: string,
  scope: string,
  fingerprint: string,
  load: () => Promise<T>,
): Promise<T> {
  const key = entryKey(userId, scope)
  const now = Date.now()
  const hit = entries.get(key)
  if (hit && hit.fingerprint === fingerprint && hit.expiresAt > now) return hit.value as T
  if (hit && hit.expiresAt <= now) entries.delete(key)

  const flight = flights.get(key)
  if (flight && flight.fingerprint === fingerprint) return flight.promise as Promise<T>

  const generation = generations.get(userId) ?? 0
  const promise = load()
  const own: Flight<T> = { fingerprint, promise }
  flights.set(key, own)
  try {
    const value = await promise
    if ((generations.get(userId) ?? 0) === generation) {
      entries.delete(key)
      entries.set(key, { fingerprint, expiresAt: Date.now() + MODEL_LIST_TTL_MS, value })
      while (entries.size > MAX_ENTRIES) entries.delete(entries.keys().next().value as string)
    }
    return value
  } finally {
    if (flights.get(key) === own) flights.delete(key)
  }
}

/** Drop every list of `userId`, after one of its providers changed. */
export function forgetModelLists(userId: string): void {
  generations.set(userId, (generations.get(userId) ?? 0) + 1)
  const prefix = `${userId}${SEPARATOR}`
  for (const key of [...entries.keys()]) if (key.startsWith(prefix)) entries.delete(key)
  for (const key of [...flights.keys()]) if (key.startsWith(prefix)) flights.delete(key)
}

/** Tests only: start from an empty cache. */
export function resetModelListCache(): void {
  entries.clear()
  flights.clear()
  generations.clear()
}
