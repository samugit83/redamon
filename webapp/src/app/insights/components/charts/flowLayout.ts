/**
 * Layout of a two-column flow chart: sources on the left, targets on the right,
 * every link as thick at both ends as its value times one scale. Pure, so its
 * invariants are tested without a browser (flowLayout.test.ts).
 *
 * A label needs a slot at least `minSlot` px tall, but a node's bar stays
 * exactly value x scale: a small node gets room for its label without the scale
 * shrinking for every other node, and the bar is centred in its slot so the
 * label lines up with it. A change of `group` between two targets opens
 * `groupGap` px, where the caller draws the group's heading.
 */

export interface FlowNodeIn {
  key: string
  value: number
  name?: string
  group?: string
}

export interface FlowLinkIn {
  source: string
  target: string
  value: number
}

export interface FlowNode extends FlowNodeIn {
  x: number
  /** Top of the bar. */
  y: number
  /** Bar height: value x scale. */
  h: number
  /** Centre of the label slot. */
  cy: number
  slotTop: number
  slot: number
}

export interface FlowLink extends FlowLinkIn {
  /** Band thickness: value x scale. */
  w: number
  sy0: number
  sy1: number
  ty0: number
  ty1: number
  path: string
}

export interface FlowLayoutInput {
  sources: FlowNodeIn[]
  targets: FlowNodeIn[]
  links: FlowLinkIn[]
  height: number
  x0: number
  x1: number
  nodeW?: number
  gap?: number
  minSlot?: number
  groupGap?: number
}

export interface FlowLayout {
  scale: number
  sources: FlowNode[]
  targets: FlowNode[]
  groups: { group: string | undefined; y: number }[]
  links: FlowLink[]
  nodeW: number
}

export function layoutFlow({
  sources, targets, links, height, x0, x1, nodeW = 8, gap = 6, minSlot = 18, groupGap = 0,
}: FlowLayoutInput): FlowLayout {
  const groupStarts = targets.filter((t, i) => i > 0 && t.group !== targets[i - 1].group).length
  const scale = Math.min(
    fitScale(sources, height, gap, minSlot, 0),
    fitScale(targets, height, gap, minSlot, groupStarts * groupGap),
  )
  const finite = Number.isFinite(scale) ? scale : 0

  const place = (nodes: FlowNodeIn[], x: number, extra: number) => {
    const slots = nodes.map(n => Math.max(n.value * finite, minSlot))
    const used = slots.reduce((a, b) => a + b, 0) + gap * Math.max(0, nodes.length - 1) + extra
    let y = Math.max(0, (height - used) / 2)
    const groups: { group: string | undefined; y: number }[] = []
    const placed: FlowNode[] = nodes.map((n, i) => {
      if (i > 0 && n.group !== nodes[i - 1].group) { groups.push({ group: n.group, y }); y += groupGap }
      const h = n.value * finite
      const out: FlowNode = { ...n, x, y: y + (slots[i] - h) / 2, h, cy: y + slots[i] / 2, slotTop: y, slot: slots[i] }
      y += slots[i] + gap
      return out
    })
    return { placed, groups }
  }
  const src = place(sources, x0, 0)
  const tgt = place(targets, x1, groupStarts * groupGap)
  const sIdx = new Map(src.placed.map((n, i) => [n.key, i]))
  const tIdx = new Map(tgt.placed.map((n, i) => [n.key, i]))

  const out: FlowLink[] = links
    .filter(l => l.value > 0 && sIdx.has(l.source) && tIdx.has(l.target))
    .map(l => ({ ...l, w: l.value * finite, sy0: 0, sy1: 0, ty0: 0, ty1: 0, path: '' }))
  // Each node's links stacked in the other column's order, so bands cross as little as they can.
  const sOff = new Map<string, number>()
  const tOff = new Map<string, number>()
  for (const l of [...out].sort((a, b) =>
    sIdx.get(a.source)! - sIdx.get(b.source)! || tIdx.get(a.target)! - tIdx.get(b.target)!)) {
    const n = src.placed[sIdx.get(l.source)!]
    const o = sOff.get(l.source) || 0
    l.sy0 = n.y + o; l.sy1 = l.sy0 + l.w; sOff.set(l.source, o + l.w)
  }
  for (const l of [...out].sort((a, b) =>
    tIdx.get(a.target)! - tIdx.get(b.target)! || sIdx.get(a.source)! - sIdx.get(b.source)!)) {
    const n = tgt.placed[tIdx.get(l.target)!]
    const o = tOff.get(l.target) || 0
    l.ty0 = n.y + o; l.ty1 = l.ty0 + l.w; tOff.set(l.target, o + l.w)
  }
  const xs = x0 + nodeW
  const xt = x1
  const xm = (xs + xt) / 2
  for (const l of out) {
    l.path = `M${xs},${l.sy0}C${xm},${l.sy0} ${xm},${l.ty0} ${xt},${l.ty0}` +
      `L${xt},${l.ty1}C${xm},${l.ty1} ${xm},${l.sy1} ${xs},${l.sy1}Z`
  }
  return { scale: finite, sources: src.placed, targets: tgt.placed, groups: tgt.groups, links: out, nodeW }
}

/** The largest scale at which every node's slot, the gaps and `extra` fit in `height`. */
function fitScale(nodes: FlowNodeIn[], height: number, gap: number, minSlot: number, extra: number): number {
  const total = nodes.reduce((a, n) => a + n.value, 0)
  if (!total) return Infinity
  const room = height - gap * Math.max(0, nodes.length - 1) - extra
  let s = room / total
  for (let i = 0; i < 12; i++) {
    const small = nodes.filter(n => n.value * s < minSlot)
    const big = total - small.reduce((a, n) => a + n.value, 0)
    if (!big) break
    const next = (room - small.length * minSlot) / big
    if (Math.abs(next - s) < 1e-9) break
    s = next
  }
  // A smaller scale can only shrink the slots, so stepping down always ends inside the height.
  const used = (k: number) => nodes.reduce((a, n) => a + Math.max(n.value * k, minSlot), 0)
  while (s > 0 && used(s) > room + 1e-6) s *= 0.98
  return Math.max(0, s)
}
