/**
 * Single-flight with an optional short memo, for reads the server computes per project.
 *
 * Concurrent calls with the same key share one in-flight load; with `ttlMs > 0` a settled value is
 * also served for that long. A failed load is never kept: the next call loads again.
 *
 * The KEY decides who may share an answer, so the caller builds it from everything that changes the
 * answer for the reader (the project, the tenant, the reader's view class, the watermarks...). This
 * module never decides access: the caller authorizes every request before it asks, hit or miss.
 *
 * Stores live on `globalThis` under a Symbol.for key: Next.js loads a module once per server bundle,
 * so a module-level Map would give /api/insights/summary and /api/insights/cves two memos that never
 * meet (lib/navigator/runRegistry.ts and lib/authz/flags.ts keep their state the same way).
 *
 * `invalidate(scope)` drops every entry of a project, in flight or settled: a later call loads
 * again, and a load that was in flight when it was dropped never writes its value back.
 */

export interface FlightMemoOptions {
  /** Names the store on globalThis; one name, one store. */
  name: string
  /** How long a settled value is served; 0 shares only loads that are still in flight. */
  ttlMs: number
  /** Entries kept at most, oldest first out (a value can be large). */
  maxEntries: number
  /**
   * Drop the project's entries whenever the graph cache of the project is invalidated (a mute, a
   * verdict, a node delete, an activation, a transfer): the value is read from that graph.
   */
  followsGraph?: boolean
}

export interface FlightMemo<T> {
  /** The value for `key`, loading it unless a load is in flight or a value is fresh. */
  run(scope: string, key: string, load: () => Promise<T>): Promise<T>
  /** Drop every entry of `scope` (a project id). */
  invalidate(scope: string): void
  /** Test hook: drop everything. */
  clear(): void
  /** Test hook: the number of entries held. */
  size(): number
}

interface Entry {
  scope: string
  promise: Promise<unknown>
  /** Null while the load is in flight. */
  settledAt: number | null
}

interface Store {
  entries: Map<string, Entry>
  ttlMs: number
  maxEntries: number
  followsGraph: boolean
}

const STORES = Symbol.for('redamon.flightMemo.stores')
type Global = typeof globalThis & { [STORES]?: Map<string, Store> }

function stores(): Map<string, Store> {
  const g = globalThis as Global
  if (!g[STORES]) g[STORES] = new Map()
  return g[STORES]
}

function dropScope(store: Store, scope: string): void {
  for (const [key, entry] of store.entries) {
    if (entry.scope === scope) store.entries.delete(key)
  }
}

/** Drop the project's entries from every memo that follows the graph (called by the graph cache). */
export function invalidateGraphFollowers(projectId: string): void {
  for (const store of stores().values()) {
    if (store.followsGraph) dropScope(store, projectId)
  }
}

export function flightMemo<T>(opts: FlightMemoOptions): FlightMemo<T> {
  const all = stores()
  let store = all.get(opts.name)
  if (!store) {
    store = { entries: new Map(), ttlMs: opts.ttlMs, maxEntries: opts.maxEntries, followsGraph: opts.followsGraph === true }
    all.set(opts.name, store)
  }
  // Every bundle's copy of a caller builds the same options; the store keeps the latest.
  store.ttlMs = opts.ttlMs
  store.maxEntries = opts.maxEntries
  store.followsGraph = opts.followsGraph === true
  const s = store

  return {
    run(scope, key, load) {
      const held = s.entries.get(key)
      if (held) {
        if (held.settledAt === null) return held.promise as Promise<T>
        if (Date.now() - held.settledAt <= s.ttlMs) {
          s.entries.delete(key)
          s.entries.set(key, held)
          return held.promise as Promise<T>
        }
        s.entries.delete(key)
      }

      const entry: Entry = { scope, promise: Promise.resolve(), settledAt: null }
      const promise = (async () => load())().then(
        value => {
          if (s.entries.get(key) === entry) {
            if (s.ttlMs > 0) entry.settledAt = Date.now()
            else s.entries.delete(key)
          }
          return value
        },
        (err: unknown) => {
          if (s.entries.get(key) === entry) s.entries.delete(key)
          throw err
        },
      )
      entry.promise = promise
      s.entries.set(key, entry)
      while (s.entries.size > s.maxEntries) {
        const oldest = s.entries.keys().next()
        if (oldest.done) break
        s.entries.delete(oldest.value)
      }
      return promise
    },
    invalidate(scope) {
      dropScope(s, scope)
    },
    clear() {
      s.entries.clear()
    },
    size() {
      return s.entries.size
    },
  }
}
