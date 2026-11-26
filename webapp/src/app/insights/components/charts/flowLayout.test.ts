/** @vitest-environment node */
/**
 * The flow chart's layout (Overview: every finding, from type to disposition).
 * Ported from the mockup's checkFlowLayout (tools/invariants.mjs): each node's
 * bands fill its bar at both ends, every band is value x scale, label slots
 * never overlap and the whole fits the height, including one large type beside
 * seven one-finding types on both sides.
 */
import { describe, test, expect } from 'vitest'
import { layoutFlow } from './flowLayout'
import { DISPOSITIONS, FLOW_TARGETS } from '@/lib/insights/vocab'

type Row = { label: string; total: number; [key: string]: number | string }
const EPS = 1e-6

const num = (r: Row, k: string) => Number(r[k] ?? 0)

function check(rows: Row[], height = 260, minSlot = 16) {
  const totals = Object.fromEntries(FLOW_TARGETS.map(k => [k, rows.reduce((n, r) => n + num(r, k), 0)]))
  const L = layoutFlow({
    sources: rows.map(r => ({ key: r.label, value: r.total })),
    targets: FLOW_TARGETS.filter(k => totals[k] > 0)
      .map(k => ({ key: k, value: totals[k], group: (DISPOSITIONS as readonly string[]).includes(k) ? 'counted' : 'not counted' })),
    links: rows.flatMap(r => FLOW_TARGETS.map(k => ({ source: r.label, target: k, value: num(r, k) }))),
    height, x0: 170, x1: 760, gap: 4, minSlot, groupGap: 22,
  })
  const sides = [
    { nodes: L.sources, key: 'source' as const, a: 'sy0' as const, b: 'sy1' as const },
    { nodes: L.targets, key: 'target' as const, a: 'ty0' as const, b: 'ty1' as const },
  ]
  for (const side of sides) {
    for (const n of side.nodes) {
      const mine = L.links.filter(l => l[side.key] === n.key)
      expect(Math.abs(mine.reduce((s, l) => s + l.w, 0) - n.h), `${side.key} ${n.key}: bands fill the bar`).toBeLessThan(EPS)
      for (const l of mine) {
        expect(l[side.a]).toBeGreaterThanOrEqual(n.y - EPS)
        expect(l[side.b]).toBeLessThanOrEqual(n.y + n.h + EPS)
      }
      expect(n.slot).toBeGreaterThanOrEqual(minSlot - EPS)
      expect(n.h).toBeLessThanOrEqual(n.slot + EPS)
    }
    const sorted = [...side.nodes].sort((a, b) => a.slotTop - b.slotTop)
    sorted.forEach((n, i) => {
      if (i) expect(sorted[i - 1].slotTop + sorted[i - 1].slot, `${side.key}: labels overlap at ${n.key}`).toBeLessThanOrEqual(n.slotTop + EPS)
    })
    expect(sorted[0].slotTop).toBeGreaterThanOrEqual(-EPS)
    expect(sorted.at(-1)!.slotTop + sorted.at(-1)!.slot).toBeLessThanOrEqual(height + EPS)
  }
  for (const l of L.links) expect(Math.abs(l.w - l.value * L.scale)).toBeLessThan(EPS)
  return L
}

const zero = Object.fromEntries(FLOW_TARGETS.map(k => [k, 0]))

describe('layoutFlow', () => {
  test('a realistic project: bands fill both ends, slots never overlap, all fits', () => {
    check([
      { label: 'Vulnerability', ...zero, reportable: 6, candidate: 90, info: 30, excluded: 8, muted: 6, stale: 3, leads: 14, total: 157 },
      { label: 'Secret', ...zero, reportable: 2, candidate: 12, info: 9, excluded: 3, muted: 1, total: 27 },
      { label: 'JsReconFinding', ...zero, candidate: 15, info: 14, excluded: 2, muted: 3, stale: 2, total: 36 },
      { label: 'ExploitGvm', ...zero, reportable: 2, total: 2 },
    ])
  })

  test('one large type beside seven one-finding types still fits, every label in its own slot', () => {
    check([
      { label: 'big', ...zero, reportable: 1, candidate: 893, info: 1, excluded: 1, muted: 1, stale: 1, leads: 2, total: 900 },
      ...FLOW_TARGETS.map((k, i) => ({ label: `tiny${i}`, ...zero, [k]: 1, total: 1 })),
    ])
  })

  test('a group change opens the group gap and is reported where the caller draws its heading', () => {
    const L = check([{ label: 'Vulnerability', ...zero, candidate: 5, muted: 2, total: 7 }])
    expect(L.groups).toHaveLength(1)
    expect(L.groups[0].group).toBe('not counted')
  })

  test('a zero band and a band to an absent node are dropped, never drawn as a line', () => {
    const L = layoutFlow({
      sources: [{ key: 'a', value: 3 }], targets: [{ key: 'x', value: 3 }],
      links: [{ source: 'a', target: 'x', value: 3 }, { source: 'a', target: 'y', value: 2 }, { source: 'a', target: 'x', value: 0 }],
      height: 100, x0: 0, x1: 200,
    })
    expect(L.links).toHaveLength(1)
  })

  test('nothing to draw gives an empty layout, never NaN', () => {
    const L = layoutFlow({ sources: [], targets: [], links: [], height: 100, x0: 0, x1: 200 })
    expect(L.scale).toBe(0)
    expect(L.links).toEqual([])
  })
})
