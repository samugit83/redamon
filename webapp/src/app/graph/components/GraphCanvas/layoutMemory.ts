import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { GraphData, GraphNode } from '../../types'

type Dims = 2 | 3
interface Point { x: number; y: number; z?: number }

/** Settled layouts kept for this tab, most recent last: a project in 3D and in 2D, for two projects. */
export const MAX_LAYOUTS = 4
/** Positions kept per layout; the ones seen longest ago go first. */
export const MAX_LAYOUT_NODES = 20_000
const layouts = new Map<string, Map<string, Point>>()

const keyOf = (cacheKey: string, dims: Dims) => `${dims}d:${cacheKey}`

function isPlaced(node: GraphNode, dims: Dims) {
  return Number.isFinite(node.x) && Number.isFinite(node.y) && (dims === 2 || Number.isFinite(node.z))
}

export function recallLayout(cacheKey: string, dims: Dims) {
  const key = keyOf(cacheKey, dims)
  const layout = layouts.get(key)
  if (layout) {
    layouts.delete(key)
    layouts.set(key, layout)
  }
  return layout
}

/** Keep the placed nodes' positions, merged over what the layout already held. */
export function rememberLayout(cacheKey: string, dims: Dims, nodes: GraphNode[]) {
  const key = keyOf(cacheKey, dims)
  const layout = layouts.get(key) ?? new Map<string, Point>()
  layouts.delete(key)
  layouts.set(key, layout)
  for (const node of nodes) {
    if (!isPlaced(node, dims)) continue
    layout.delete(node.id)
    layout.set(node.id, dims === 3 ? { x: node.x!, y: node.y!, z: node.z! } : { x: node.x!, y: node.y! })
  }
  for (const id of layout.keys()) {
    if (layout.size <= MAX_LAYOUT_NODES) break
    layout.delete(id)
  }
  for (const oldest of layouts.keys()) {
    if (layouts.size <= MAX_LAYOUTS) break
    layouts.delete(oldest)
  }
}

export function clearLayouts() {
  layouts.clear()
}

/**
 * How a data change moves the layout:
 * - `hold`: every node is already laid out (or remembered) and the links are unchanged, so nothing moves;
 * - `merge`: most nodes are laid out, the new ones settle in without warm-up and cool down fast;
 * - `full`: mostly new nodes, the normal layout run.
 */
export type LayoutMode = 'hold' | 'merge' | 'full'
const STRENGTH: Record<LayoutMode, number> = { hold: 0, merge: 1, full: 2 }

interface Previous { ids: Set<string>; links: number }

export function planLayout(nodes: GraphNode[], links: number, previous: Previous | null, remembered?: Map<string, Point>): LayoutMode {
  let fresh = 0
  for (const node of nodes) {
    if (!previous?.ids.has(node.id) && !remembered?.has(node.id)) fresh++
  }
  if (fresh === 0 && (!previous || previous.links === links)) return 'hold'
  return fresh * 2 <= nodes.length ? 'merge' : 'full'
}

/**
 * Put remembered positions on the nodes this canvas has not laid out yet. A node the simulation
 * already holds is left alone; any other position (a neighbour's seed, a 2D one in 3D, an older
 * run's) gives way to the settled one.
 */
function restoreLayout(nodes: GraphNode[], remembered: Map<string, Point>, laidOut: Set<string> | undefined, dims: Dims) {
  for (const node of nodes) {
    if (laidOut?.has(node.id)) continue
    const point = remembered.get(node.id)
    if (!point) continue
    node.x = point.x
    node.y = point.y
    if (dims === 3) node.z = point.z
  }
}

export interface LayoutRun {
  warmupTicks: number
  cooldownTicks: number
  cooldownTime: number
  alphaDecay: number
}

/**
 * A merge's run: no synchronous warm-up at full heat, a faster cool-down (under half the energy a
 * normal run puts in) and a stop within MERGE_TICKS, so new nodes find their place and the rest
 * barely moves.
 */
export const MERGE_TICKS = 100
export const MERGE_ALPHA_DECAY = 0.05
const MERGE_TIME_MS = 3000
const mergeRun = (normal: LayoutRun): LayoutRun => ({
  warmupTicks: 0,
  cooldownTicks: Math.min(MERGE_TICKS, normal.cooldownTicks),
  cooldownTime: Math.min(MERGE_TIME_MS, normal.cooldownTime),
  alphaDecay: MERGE_ALPHA_DECAY,
})

interface Seen { data: GraphData; cacheKey?: string; ids: Set<string>; links: number; mode: LayoutMode; settled: boolean }

/**
 * Plans the layout run for each new graph and remembers settled positions per `cacheKey` (a
 * project) across mounts. The library re-heats to alpha 1 on every graphData change and exposes no
 * alpha setter, so a hold stops it on the first tick (cooldownTicks 0) and a merge cools it fast;
 * once the engine stops, the normal run comes back for drags and the next full layout.
 */
export function useLayoutPlan(data: GraphData, dims: Dims, normal: LayoutRun, cacheKey?: string) {
  const [seen, setSeen] = useState<Seen | null>(null)
  let plan = seen
  if (!plan || plan.data !== data || plan.cacheKey !== cacheKey) {
    const remembered = cacheKey ? recallLayout(cacheKey, dims) : undefined
    const previous = plan && plan.cacheKey === cacheKey ? plan : null
    let mode = planLayout(data.nodes, data.links.length, previous, remembered)
    // A run still going (a refetch during the first layout) is carried on, never cut short.
    if (previous && !previous.settled && STRENGTH[previous.mode] > STRENGTH[mode]) mode = previous.mode
    if (remembered) restoreLayout(data.nodes, remembered, previous?.ids, dims)
    plan = { data, cacheKey, ids: new Set(data.nodes.map(node => node.id)), links: data.links.length, mode, settled: false }
    setSeen(plan)
  }

  const latest = useRef({ data, cacheKey })
  useLayoutEffect(() => { latest.current = { data, cacheKey } }, [data, cacheKey])
  const remember = useCallback(() => {
    const { data, cacheKey } = latest.current
    if (cacheKey) rememberLayout(cacheKey, dims, data.nodes)
  }, [dims])
  useEffect(() => remember, [remember])

  /** Call when the engine stops: the layout is settled. */
  const settle = useCallback(() => {
    remember()
    setSeen(s => (s && !s.settled ? { ...s, settled: true } : s))
  }, [remember])

  const run = plan.settled || plan.mode === 'full' ? normal
    : plan.mode === 'hold' ? { ...normal, warmupTicks: 0, cooldownTicks: 0 }
    : mergeRun(normal)
  return { mode: plan.mode, run, settle }
}
