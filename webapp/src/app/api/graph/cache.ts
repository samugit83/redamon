import { createHash, randomBytes } from 'crypto'
import {
  GRAPH_PERF_DEBUG,
  GRAPH_CACHE_MAX_ENTRIES,
  GRAPH_CACHE_MAX_ELEMENTS,
  GRAPH_CACHE_TTL_MS,
} from './config'
import { invalidateGraphFollowers } from './flightMemo'
import type { TruncationInfo } from './truncate'

/** What the cache reads of a node: its id, and the properties the ETag hashes. */
interface CachedNode {
  id: string
  properties?: Record<string, unknown>
}

interface CachedGraph {
  nodes: CachedNode[]
  links: unknown[]
}

export interface CacheEntry {
  data: CachedGraph
  etag: string
  timestamp: number
  /** Truncation state is cached WITH the payload: a cache hit must report the
   *  same "showing N of M" the miss did, or the UI flips between complete and
   *  partial for identical data. */
  info?: TruncationInfo
  /** nodes+links, kept so eviction does not have to re-walk the payload. */
  elements: number
}

/**
 * Bounded LRU. Map preserves insertion order, so the oldest key is the first
 * one `keys().next()` yields; re-inserting on read moves an entry to the back.
 *
 * WHY BOUNDED: this used to be an unbounded Map keyed by project. N projects
 * with large graphs each pinned a full copy of their payload for the whole
 * process lifetime -- on top of the response object and its JSON string. The
 * webapp OOM that started this work had that as a multiplier.
 *
 * It holds the project's graph as read, BEFORE any reader's view: keyed by the
 * project alone, never by who reads it. Every route applies graphReadView to
 * what it gets from here, hit or miss.
 *
 * On globalThis under a Symbol.for key: Next.js loads a module once per server
 * bundle, so a module-level Map gave GET /api/graph a cache that the mute,
 * verdict and activation routes, which invalidate it, never reached.
 */
interface GraphCacheState {
  cache: Map<string, CacheEntry>
  totalElements: number
  /** The read in flight per project; a miss joins it rather than reading again. */
  inflight: Map<string, { promise: Promise<CacheEntry> }>
  /**
   * Per project, how many times it was invalidated: every write the webapp makes to a graph
   * invalidates it, whatever the write touched, so the count is in the ETag. `boot` keeps a count
   * that restarted with the process from matching one a browser holds from before.
   */
  writes: Map<string, number>
  boot: string
}

const STATE = Symbol.for('redamon.graph.cache')
type Global = typeof globalThis & { [STATE]?: GraphCacheState }

function state(): GraphCacheState {
  const g = globalThis as Global
  const s = g[STATE] ??= { cache: new Map(), totalElements: 0, inflight: new Map() } as GraphCacheState
  // A dev server's hot reload keeps the state an older copy of this module made.
  s.writes ??= new Map()
  s.boot ??= randomBytes(4).toString('hex')
  return s
}

function writesOf(projectId: string): number {
  return state().writes.get(projectId) ?? 0
}

const TTL = GRAPH_CACHE_TTL_MS

/**
 * What a finding's disposition reads from the Priority Board. A triage run or a
 * verdict changes these and nothing structural, so without them a revalidation
 * got a 304 and the node drawer kept the disposition from before the run.
 */
const TRIAGE_ETAG_PROPS = [
  'triage_tier_rule', 'triage_state', 'triage_status', 'triage_source',
  'triage_disposition', 'triage_blocker',
] as const

/**
 * Where a node's write time is, best first: the order the graph tables read it in
 * (RedZoneTables/updatedAt.tsx), since the chain and package labels stamp no `updated_at`.
 */
const WRITE_TIME_PROPS = ['updated_at', 'last_seen', 'created_at', 'first_seen'] as const

/** A Cypher temporal's fields, each a number or a driver Integer. */
const TEMPORAL_FIELDS = [
  'year', 'month', 'day', 'hour', 'minute', 'second', 'nanosecond', 'timeZoneOffsetSeconds',
] as const

/** Arbitrary primes that set one hashed field apart from the next. */
const LINK_MARK = 104729
const FIELD_MARK = 7919

const mix = (hash: number, code: number): number => ((hash << 5) - hash + code) | 0

function mixText(hash: number, text: string): number {
  for (let j = 0; j < text.length; j++) hash = mix(hash, text.charCodeAt(j))
  return hash
}

/** Both 32-bit halves: an epoch in milliseconds does not fit in one. */
function mixNumber(hash: number, n: number): number {
  return mix(mix(hash, n | 0), Math.floor(n / 4294967296) | 0)
}

/** A write time as Neo4j answers it: a temporal object (driver Integers or numbers), or a string. */
function mixWriteTime(hash: number, value: unknown): number {
  if (typeof value === 'string') return mixText(hash, value)
  if (typeof value === 'number') return mixNumber(hash, value)
  if (!value || typeof value !== 'object') return hash
  const temporal = value as Record<string, unknown>
  for (let f = 0; f < TEMPORAL_FIELDS.length; f++) {
    const part = temporal[TEMPORAL_FIELDS[f]]
    if (typeof part === 'number') hash = mixNumber(hash, part)
    else if (part && typeof part === 'object') {
      const { low, high } = part as { low?: unknown; high?: unknown }
      if (typeof low === 'number') hash = mix(hash, low)
      if (typeof high === 'number') hash = mix(hash, high)
    }
  }
  return hash
}

/**
 * A fast ETag from graph data, in one pass over what the read returned: each node's id, each
 * finding's triage result (a triage write stamps no write time) and each node's write time, each
 * link's ends and type, and the project's count of webapp writes. A property a writer changes
 * without stamping a write time keeps it, unless the webapp made the write (`writes`).
 */
function generateEtag(nodes: CachedNode[], links: unknown[], writes: number): string {
  let hash = 0
  for (let i = 0; i < nodes.length; i++) {
    hash = mixText(hash, nodes[i].id as string)
    const props = nodes[i].properties
    if (props) {
      for (let k = 0; k < TRIAGE_ETAG_PROPS.length; k++) {
        const value = props[TRIAGE_ETAG_PROPS[k]]
        if (typeof value !== 'string') continue
        hash = mixText(mix(hash, (k + 1) * FIELD_MARK), value)
      }
      for (let k = 0; k < WRITE_TIME_PROPS.length; k++) {
        const value = props[WRITE_TIME_PROPS[k]]
        if (value === undefined || value === null) continue
        hash = mixWriteTime(mix(hash, (k + 1) * LINK_MARK), value)
        break
      }
    }
    hash = (hash ^ (i * 2654435761)) | 0 // mix with position
  }
  for (let i = 0; i < links.length; i++) {
    const link = links[i] as { source?: unknown; target?: unknown; type?: unknown } | null
    hash = mix(hash, LINK_MARK)
    if (!link) continue
    hash = mixText(mix(hash, FIELD_MARK), String(link.source))
    hash = mixText(mix(hash, FIELD_MARK), String(link.target))
    hash = mixText(mix(hash, FIELD_MARK), String(link.type))
    hash = (hash ^ (i * 2654435761)) | 0
  }

  const raw = `${state().boot}:${writes}:${nodes.length}:${links.length}:${hash >>> 0}`
  return createHash('md5').update(raw).digest('hex').slice(0, 16)
}

function drop(projectId: string): void {
  const s = state()
  const entry = s.cache.get(projectId)
  if (!entry) return
  s.totalElements -= entry.elements
  if (s.totalElements < 0) s.totalElements = 0
  s.cache.delete(projectId)
}

/** Evict oldest-first until BOTH bounds are satisfied. */
function evictToFit(): void {
  const s = state()
  const maxEntries = GRAPH_CACHE_MAX_ENTRIES()
  const maxElements = GRAPH_CACHE_MAX_ELEMENTS()
  while (s.cache.size > maxEntries || s.totalElements > maxElements) {
    const oldest = s.cache.keys().next()
    if (oldest.done) break
    if (GRAPH_PERF_DEBUG) {
      console.log(`[GraphPerf:Cache] EVICT projectId=${oldest.value} (entries=${s.cache.size} elements=${s.totalElements})`)
    }
    drop(oldest.value)
  }
}

export function getCached(projectId: string): CacheEntry | null {
  const cache = state().cache
  const entry = cache.get(projectId)
  if (!entry) return null

  const age = Date.now() - entry.timestamp
  if (age > TTL) {
    drop(projectId)
    if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:Cache] EXPIRED projectId=${projectId} (age=${age}ms)`)
    return null
  }

  // Touch: re-insert so this becomes the most-recently-used key.
  cache.delete(projectId)
  cache.set(projectId, entry)
  return entry
}

/** `writes`: the project's write count when its read started, so a write after it changes the ETag. */
function entryOf(data: CachedGraph, writes: number, info?: TruncationInfo): CacheEntry {
  return {
    data, etag: generateEtag(data.nodes, data.links, writes), timestamp: Date.now(), info,
    elements: data.nodes.length + data.links.length,
  }
}

function store(projectId: string, entry: CacheEntry): void {
  const s = state()
  drop(projectId) // replacing: release the previous entry's element count first
  s.cache.set(projectId, entry)
  s.totalElements += entry.elements
  evictToFit()
  if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:Cache] SET projectId=${projectId} etag=${entry.etag} nodes=${entry.data.nodes.length} links=${entry.data.links.length}`)
}

export function setCached(
  projectId: string,
  data: CachedGraph,
  info?: TruncationInfo,
): string {
  const entry = entryOf(data, writesOf(projectId), info)
  store(projectId, entry)
  return entry.etag
}

/**
 * The project's graph on a cache miss: concurrent misses of a project share one
 * read (single-flight), and its result is cached for the next requests. The
 * read is the project's, never a reader's: each caller applies its own view.
 *
 * A read in flight when the project is invalidated (a mute, a delete, a fresh
 * request) still answers the requests that joined it before, but is never
 * cached and is never joined again: the next miss reads the graph anew.
 */
export function loadGraph(
  projectId: string,
  read: () => Promise<{ data: CachedGraph; info?: TruncationInfo }>,
): Promise<CacheEntry> {
  const s = state()
  const flying = s.inflight.get(projectId)
  if (flying) return flying.promise

  // Registered before the read starts, so a read that throws at once still
  // finds and removes its own entry.
  const flight = {} as { promise: Promise<CacheEntry> }
  s.inflight.set(projectId, flight)
  const writes = writesOf(projectId)
  flight.promise = (async () => {
    try {
      const { data, info } = await read()
      const entry = entryOf(data, writes, info)
      if (s.inflight.get(projectId) === flight) store(projectId, entry)
      return entry
    } finally {
      if (s.inflight.get(projectId) === flight) s.inflight.delete(projectId)
    }
  })()
  return flight.promise
}

/** The project's graph changed, or may have: drop what is cached of it and change its ETag. */
export function invalidateCache(projectId: string): void {
  const s = state()
  s.writes.set(projectId, writesOf(projectId) + 1)
  s.inflight.delete(projectId)
  invalidateGraphFollowers(projectId)
  if (s.cache.has(projectId)) {
    drop(projectId)
    if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:Cache] INVALIDATE projectId=${projectId}`)
  }
}

/** Test/introspection hook: current cache occupancy. */
export function cacheStats(): { entries: number; elements: number } {
  const s = state()
  return { entries: s.cache.size, elements: s.totalElements }
}

/** Test hook: drop everything, reads in flight included. */
export function clearCache(): void {
  const s = state()
  s.cache.clear()
  s.inflight.clear()
  s.writes.clear()
  s.totalElements = 0
}
