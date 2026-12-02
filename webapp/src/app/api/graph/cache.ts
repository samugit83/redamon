import { createHash } from 'crypto'
import {
  GRAPH_PERF_DEBUG,
  GRAPH_CACHE_MAX_ENTRIES,
  GRAPH_CACHE_MAX_ELEMENTS,
} from './config'
import { invalidateGraphFollowers } from './flightMemo'
import type { TruncationInfo } from './truncate'

/** What the cache reads of a node: its id, and the triage properties the ETag hashes. */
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
}

const STATE = Symbol.for('redamon.graph.cache')
type Global = typeof globalThis & { [STATE]?: GraphCacheState }

function state(): GraphCacheState {
  const g = globalThis as Global
  if (!g[STATE]) g[STATE] = { cache: new Map(), totalElements: 0, inflight: new Map() }
  return g[STATE]
}

const TTL = 10_000 // 10 seconds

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
 * Generate a fast ETag from graph data.
 * XOR-hashes all node IDs, plus each finding's triage result, for an O(n)
 * fingerprint. Other property changes keep the ETag.
 */
function generateEtag(nodes: CachedNode[], links: unknown[]): string {
  // Fast numeric hash: XOR all node ID chars with position mixing
  let hash = 0
  for (let i = 0; i < nodes.length; i++) {
    const id = nodes[i].id as string
    for (let j = 0; j < id.length; j++) {
      hash = ((hash << 5) - hash + id.charCodeAt(j)) | 0
    }
    const props = nodes[i].properties
    if (props) {
      for (let k = 0; k < TRIAGE_ETAG_PROPS.length; k++) {
        const value = props[TRIAGE_ETAG_PROPS[k]]
        if (typeof value !== 'string') continue
        hash = ((hash << 5) - hash + (k + 1) * 7919) | 0
        for (let j = 0; j < value.length; j++) {
          hash = ((hash << 5) - hash + value.charCodeAt(j)) | 0
        }
      }
    }
    hash = (hash ^ (i * 2654435761)) | 0 // mix with position
  }

  const raw = `${nodes.length}:${links.length}:${hash >>> 0}`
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

function entryOf(data: CachedGraph, info?: TruncationInfo): CacheEntry {
  return {
    data, etag: generateEtag(data.nodes, data.links), timestamp: Date.now(), info,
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
  const entry = entryOf(data, info)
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
  flight.promise = (async () => {
    try {
      const { data, info } = await read()
      const entry = entryOf(data, info)
      if (s.inflight.get(projectId) === flight) store(projectId, entry)
      return entry
    } finally {
      if (s.inflight.get(projectId) === flight) s.inflight.delete(projectId)
    }
  })()
  return flight.promise
}

export function invalidateCache(projectId: string): void {
  const s = state()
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
  s.totalElements = 0
}
