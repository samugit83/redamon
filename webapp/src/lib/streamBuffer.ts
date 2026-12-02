/**
 * Stream buffer: a capped list, rendered once per animation frame, for anything that arrives
 * one entry at a time (scan logs, partial recon, AI Gauntlet, CypherFix, the agent chat).
 *
 * A stream that runs `setState(prev => [...prev, item])` per event copies its whole history and
 * re-renders its page per event: O(n²) over a run, with no cap. Here a push is O(1) into a ring,
 * and React sees one new array per animation frame at most.
 *
 *   oldest ── dropped (a count) │ earlier (≤ earlierCap, read on demand) │ items (≤ cap) ── newest
 *
 * The cap evicts from the oldest end only, so the newest item is always in `items`. Earlier items
 * are kept, not just counted: they are references to objects the stream already built, and the
 * default 5,000 + 15,000 retains the 20,000 lines the Logs tab already shows.
 *
 * useStreamBuffer<T>(options?) -> StreamBufferHandle<T>
 *   options.cap         live window, default 5,000. Read once, at mount.
 *   options.earlierCap  evicted items kept for "load earlier", default 15,000 (0: count only). Read once.
 *   options.resetKey    project, session or run id. A change empties the buffer, and the render
 *                       that sees the new key already returns no items.
 *   options.paused      true while the list is not on screen (a closed drawer): items accumulate
 *                       and nothing re-renders. Back to false, it flushes before the next paint.
 *   options.tally       numbers to sum over every item as it leaves the live window, kept or
 *                       dropped (a thought's tokens): `evictedTally`, which plus the same numbers
 *                       over `items` is a total of the whole stream that the cap does not change.
 *                       An item is final once evicted, out of updateLatest's reach. Read once.
 *
 *   items           the live window, oldest first. The same array until the next flush, so it is
 *                   safe as a memo dependency. Read-only: change items through the methods below.
 *   earlierCount    items kept before items[0], readable with loadEarlier.
 *   droppedCount    items older than those, gone for good (say so in the UI).
 *   evictedTally    options.tally summed over every item evicted since the last clear ([] without one).
 *   loadEarlier(n)  up to n items just before items[0], oldest first, as a new array. Follows the
 *                   rendered items: a new function after each flush, call it during render.
 *   push(item), pushMany(items)  O(1) per item; never render by themselves.
 *   updateLatest(update, match?) replaces the newest live item `match` accepts (default: the
 *                   newest item), scanning from the newest end, for a chunk that extends an entry.
 *                   `update` returns a new object, or the same one for "no change". Returns
 *                   whether anything changed; evicted items are out of its reach.
 *   transform(fn)   rewrites the live window through fn(a copy). O(cap): for rare events (a
 *                   restore, settling every running card), never per chunk. Items past the cap go
 *                   to the earlier store. Returns whether anything changed.
 *   rebuild(fn)     replaces every kept item, the earlier ones too, with fn(all of them, oldest
 *                   first): for a change that reaches past the cap, such as a resync that folds a
 *                   whole stored timeline back in. O(kept). While nothing has left the live window it
 *                   is a transform; after, a clear and pushes, so the views see a replace.
 *   clear()         empties everything (a reconnect that replays the whole log, a session
 *                   switch). A clear and the pushes after it in one frame render once, with the
 *                   new items only, so a replay does not blank the list.
 *   buffer          the StreamBuffer behind the handle, stable. Hand it to a child that renders
 *                   through useStreamBufferView, so the component holding the stream does not
 *                   re-render per frame. One rendering view per buffer: `paused` is per buffer.
 *
 * No flush while the document is hidden; one as soon as it is visible again. A clear while hidden
 * or paused publishes the empty list at once, so the old items are released, not kept until the
 * list is shown again.
 */
import { useLayoutEffect, useMemo, useState, useSyncExternalStore } from 'react'

export const DEFAULT_STREAM_CAP = 5_000
export const DEFAULT_EARLIER_CAP = 15_000

/** A fixed-capacity FIFO. The backing array grows on demand up to the capacity, so an idle stream costs nothing. */
class Deque<T> {
  private buf: (T | undefined)[] = []
  private head = 0
  size = 0

  constructor(readonly capacity: number) {}

  get full(): boolean {
    return this.size >= this.capacity
  }

  /** The caller makes room first: pushing into a full deque is a bug. */
  push(item: T): void {
    // Until the array reaches the capacity it has never wrapped, so its end is the logical end.
    if (this.buf.length < this.capacity) this.buf.push(item)
    else this.buf[(this.head + this.size) % this.capacity] = item
    this.size++
  }

  shift(): T {
    const item = this.buf[this.head] as T
    this.buf[this.head] = undefined
    this.head = (this.head + 1) % this.capacity
    this.size--
    return item
  }

  /** `i` counts from the oldest item. */
  at(i: number): T {
    return this.buf[(this.head + i) % this.capacity] as T
  }

  set(i: number, item: T): void {
    this.buf[(this.head + i) % this.capacity] = item
  }

  /** A copy of items [from, to), oldest first: at most two slices. */
  toArray(from = 0, to = this.size): T[] {
    const len = to - from
    if (len <= 0) return []
    const start = (this.head + from) % this.capacity
    if (start + len <= this.buf.length) return this.buf.slice(start, start + len) as T[]
    return this.buf.slice(start).concat(this.buf.slice(0, start + len - this.buf.length)) as T[]
  }

  /** `items.length` must not exceed the capacity. */
  replace(items: readonly T[]): void {
    this.buf = items.slice()
    this.head = 0
    this.size = items.length
  }

  clear(): void {
    this.buf = []
    this.head = 0
    this.size = 0
  }
}

/**
 * The pure ring behind the hook: a live window of `cap` items, plus up to `earlierCap` items it
 * evicted, plus a count of what fell out of both. No timers, no React.
 */
export class StreamRing<T> {
  readonly cap: number
  readonly earlierCap: number
  private readonly live: Deque<T>
  private readonly earlierStore: Deque<T>
  private evictedTotal = 0
  private dropped = 0
  private sums: number[] = []

  constructor(
    cap = DEFAULT_STREAM_CAP,
    earlierCap = DEFAULT_EARLIER_CAP,
    private readonly tally?: (item: T) => readonly number[],
  ) {
    this.cap = Math.max(1, Math.floor(cap))
    this.earlierCap = Math.max(0, Math.floor(earlierCap))
    this.live = new Deque<T>(this.cap)
    this.earlierStore = new Deque<T>(this.earlierCap)
  }

  get size(): number {
    return this.live.size
  }

  get earlierCount(): number {
    return this.earlierStore.size
  }

  get droppedCount(): number {
    return this.dropped
  }

  /** How many items have left the live window since the last clear; the position `earlier` reads back from. */
  get evicted(): number {
    return this.evictedTotal
  }

  /** The tally summed over every item evicted since the last clear, as a new array. */
  get evictedTally(): number[] {
    return this.sums.slice()
  }

  push(item: T): void {
    if (this.live.full) this.evict(this.live.shift())
    this.live.push(item)
  }

  pushMany(items: readonly T[]): void {
    for (const item of items) this.push(item)
  }

  updateLatest(update: (item: T) => T, match?: (item: T) => boolean): boolean {
    for (let i = this.live.size - 1; i >= 0; i--) {
      const item = this.live.at(i)
      if (match && !match(item)) continue
      const next = update(item)
      if (next === item) return false
      this.live.set(i, next)
      return true
    }
    return false
  }

  transform(fn: (items: T[]) => readonly T[]): boolean {
    const next = fn(this.live.toArray())
    if (next.length === this.live.size && next.every((item, i) => item === this.live.at(i))) return false
    const overflow = next.length - this.cap
    for (let i = 0; i < overflow; i++) this.evict(next[i])
    this.live.replace(overflow > 0 ? next.slice(overflow) : next)
    return true
  }

  /**
   * Replaces every kept item with fn(every kept item, oldest first). Until an item has left the
   * live window that is a transform, which keeps every position; after, the ring empties and takes
   * the answer as pushes, since a transform would evict the answer's oldest items into an earlier
   * store that already holds them. Returns which of the two it did, or 'unchanged'.
   */
  rebuild(fn: (items: T[]) => readonly T[]): 'unchanged' | 'transformed' | 'rebuilt' {
    if (this.evictedTotal === 0) return this.transform(fn) ? 'transformed' : 'unchanged'
    const next = fn(this.retained())
    const earlier = this.earlierStore.size
    if (next.length === earlier + this.live.size
      && next.every((item, i) => item === (i < earlier ? this.earlierStore.at(i) : this.live.at(i - earlier)))) {
      return 'unchanged'
    }
    this.clear()
    this.pushMany(next)
    return 'rebuilt'
  }

  /** The live window, oldest first, as a new array. */
  items(): T[] {
    return this.live.toArray()
  }

  /** Every kept item, oldest first: the earlier store, then the live window, as a new array. */
  retained(): T[] {
    return this.earlierStore.toArray().concat(this.live.toArray())
  }

  /**
   * Up to `n` kept items evicted just before the `before`-th eviction (default: now), oldest
   * first. Passing the eviction count seen at a flush reads what precedes that flush's items[0],
   * however many items were evicted since.
   */
  earlier(n: number, before = this.evictedTotal): T[] {
    const oldestKept = this.evictedTotal - this.earlierStore.size
    const hi = Math.min(before, this.evictedTotal)
    const lo = Math.max(oldestKept, hi - Math.floor(n))
    if (lo >= hi) return []
    return this.earlierStore.toArray(lo - oldestKept, hi - oldestKept)
  }

  clear(): void {
    this.live.clear()
    this.earlierStore.clear()
    this.evictedTotal = 0
    this.dropped = 0
    this.sums = []
  }

  private evict(item: T): void {
    this.evictedTotal++
    if (this.tally) {
      const counts = this.tally(item)
      for (let i = 0; i < counts.length; i++) this.sums[i] = (this.sums[i] ?? 0) + counts[i]
    }
    if (this.earlierCap === 0) {
      this.dropped++
      return
    }
    if (this.earlierStore.full) {
      this.earlierStore.shift()
      this.dropped++
    }
    this.earlierStore.push(item)
  }
}

/** What a flush publishes. `generation` and `evictedAt` tie loadEarlier to these items. */
export interface StreamSnapshot<T> {
  readonly items: readonly T[]
  readonly earlierCount: number
  readonly droppedCount: number
  readonly evictedTally: readonly number[]
  readonly generation: number
  readonly evictedAt: number
  readonly resetKey: unknown
}

export interface StreamBufferOptions<T = unknown> {
  cap?: number
  earlierCap?: number
  resetKey?: unknown
  paused?: boolean
  tally?: (item: T) => readonly number[]
}

const NO_TALLY: readonly number[] = Object.freeze([])

const EMPTY_SNAPSHOT: StreamSnapshot<never> = Object.freeze({
  items: Object.freeze([]) as readonly never[],
  earlierCount: 0,
  droppedCount: 0,
  evictedTally: NO_TALLY,
  generation: -1,
  evictedAt: 0,
  resetKey: undefined,
})

const isHidden = () => typeof document !== 'undefined' && document.visibilityState === 'hidden'

function onNextFrame(cb: () => void): () => void {
  if (typeof requestAnimationFrame === 'function') {
    const id = requestAnimationFrame(cb)
    return () => cancelAnimationFrame(id)
  }
  const id = setTimeout(cb, 16)
  return () => clearTimeout(id)
}

/**
 * The store: a StreamRing plus the frame scheduling, readable with useSyncExternalStore.
 * Methods are bound, so they can be destructured and passed around as stable callbacks.
 */
export class StreamBuffer<T> {
  private readonly ring: StreamRing<T>
  private snapshot: StreamSnapshot<T>
  private readonly listeners = new Set<() => void>()
  private dirty = false
  private cancelFrame: (() => void) | null = null
  private paused: boolean
  private resetKey: unknown
  private generation = 0

  constructor(options: StreamBufferOptions<T> = {}) {
    this.ring = new StreamRing<T>(options.cap, options.earlierCap, options.tally)
    this.paused = options.paused ?? false
    this.resetKey = options.resetKey
    this.snapshot = { ...EMPTY_SNAPSHOT, generation: 0, resetKey: this.resetKey }
  }

  push = (item: T): void => {
    this.ring.push(item)
    this.changed()
  }

  pushMany = (items: readonly T[]): void => {
    if (items.length === 0) return
    this.ring.pushMany(items)
    this.changed()
  }

  updateLatest = (update: (item: T) => T, match?: (item: T) => boolean): boolean => {
    const hit = this.ring.updateLatest(update, match)
    if (hit) this.changed()
    return hit
  }

  transform = (fn: (items: T[]) => readonly T[]): boolean => {
    const hit = this.ring.transform(fn)
    if (hit) this.changed()
    return hit
  }

  /** See StreamRing.rebuild; a rebuild is a replace for the views (a new generation). Returns whether anything changed. */
  rebuild = (fn: (items: T[]) => readonly T[]): boolean => {
    const done = this.ring.rebuild(fn)
    if (done === 'unchanged') return false
    if (done === 'rebuilt') this.generation++
    this.changed(done === 'rebuilt')
    return true
  }

  clear = (): void => {
    this.ring.clear()
    this.generation++
    this.changed(true)
  }

  /**
   * Clears when `key` differs from the current one, and publishes at once even while visible:
   * a key that changes back before a frame would otherwise match the old key's snapshot.
   */
  reset = (key: unknown): void => {
    if (Object.is(key, this.resetKey)) return
    this.resetKey = key
    this.ring.clear()
    this.generation++
    this.dirty = true
    this.stopFrame()
    this.publish()
  }

  setPaused = (paused: boolean): void => {
    if (paused === this.paused) return
    this.paused = paused
    if (paused) this.stopFrame()
    else if (this.dirty && !isHidden()) this.publish()
  }

  /** Up to `n` items just before `snapshot.items[0]`, oldest first; none once the buffer was cleared since. */
  readEarlier = (snapshot: StreamSnapshot<T>, n: number): T[] => {
    if (snapshot.generation !== this.generation) return []
    return this.ring.earlier(n, snapshot.evictedAt)
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    if (this.listeners.size === 1 && typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.onVisibility)
    }
    if (this.dirty) this.schedule()
    return () => {
      this.listeners.delete(listener)
      if (this.listeners.size > 0) return
      this.stopFrame()
      if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.onVisibility)
    }
  }

  getSnapshot = (): StreamSnapshot<T> => this.snapshot

  private changed(release = false): void {
    this.dirty = true
    // Nobody would see this frame for a while: drop the old items now rather than keep them alive.
    if (release && (this.listeners.size === 0 || this.paused || isHidden())) {
      this.stopFrame()
      this.publish()
      return
    }
    this.schedule()
  }

  private schedule(): void {
    if (this.cancelFrame || this.listeners.size === 0 || this.paused || isHidden()) return
    this.cancelFrame = onNextFrame(() => {
      this.cancelFrame = null
      if (!this.paused && !isHidden()) this.publish()
    })
  }

  private stopFrame(): void {
    this.cancelFrame?.()
    this.cancelFrame = null
  }

  private publish(): void {
    if (!this.dirty) return
    this.dirty = false
    this.snapshot = {
      items: this.ring.items(),
      earlierCount: this.ring.earlierCount,
      droppedCount: this.ring.droppedCount,
      evictedTally: this.ring.evictedTally,
      generation: this.generation,
      evictedAt: this.ring.evicted,
      resetKey: this.resetKey,
    }
    for (const listener of [...this.listeners]) listener()
  }

  private onVisibility = (): void => {
    if (isHidden() || !this.dirty || this.paused) return
    this.stopFrame()
    this.publish()
  }
}

export interface StreamBufferView<T> {
  items: readonly T[]
  earlierCount: number
  droppedCount: number
  evictedTally: readonly number[]
  loadEarlier: (n: number) => T[]
}

export interface StreamBufferHandle<T> extends StreamBufferView<T> {
  push: (item: T) => void
  pushMany: (items: readonly T[]) => void
  updateLatest: (update: (item: T) => T, match?: (item: T) => boolean) => boolean
  transform: (fn: (items: T[]) => readonly T[]) => boolean
  rebuild: (fn: (items: T[]) => readonly T[]) => boolean
  clear: () => void
  buffer: StreamBuffer<T>
}

function useSnapshot<T>(buffer: StreamBuffer<T>, paused: boolean): StreamSnapshot<T> {
  // A layout effect, so a drawer that opens paints its current lines, not the ones from when it closed.
  useLayoutEffect(() => {
    buffer.setPaused(paused)
  }, [buffer, paused])
  return useSyncExternalStore(buffer.subscribe, buffer.getSnapshot, buffer.getSnapshot)
}

function viewOf<T>(buffer: StreamBuffer<T>, snapshot: StreamSnapshot<T>): StreamBufferView<T> {
  return {
    items: snapshot.items,
    earlierCount: snapshot.earlierCount,
    droppedCount: snapshot.droppedCount,
    evictedTally: snapshot.evictedTally,
    loadEarlier: (n: number) => buffer.readEarlier(snapshot, n),
  }
}

/** Renders a buffer that another component owns and pushes into (see `buffer` above). */
export function useStreamBufferView<T>(
  buffer: StreamBuffer<T>,
  options: { paused?: boolean } = {},
): StreamBufferView<T> {
  const snapshot = useSnapshot(buffer, options.paused ?? false)
  return useMemo(() => viewOf(buffer, snapshot), [buffer, snapshot])
}

export function useStreamBuffer<T>(options: StreamBufferOptions<T> = {}): StreamBufferHandle<T> {
  const { resetKey, paused = false } = options
  const [buffer] = useState(() => new StreamBuffer<T>(options))

  useLayoutEffect(() => {
    buffer.reset(resetKey)
  }, [buffer, resetKey])

  const published = useSnapshot(buffer, paused)
  // Until the reset above runs (after this render) the store still holds the previous key's items.
  const snapshot: StreamSnapshot<T> = Object.is(published.resetKey, resetKey) ? published : EMPTY_SNAPSHOT

  return useMemo(() => ({
    ...viewOf(buffer, snapshot),
    push: buffer.push,
    pushMany: buffer.pushMany,
    updateLatest: buffer.updateLatest,
    transform: buffer.transform,
    rebuild: buffer.rebuild,
    clear: buffer.clear,
    buffer,
  }), [buffer, snapshot])
}
