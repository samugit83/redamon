import { afterEach, describe, expect, it } from 'vitest'
import { clearLayouts, MAX_LAYOUT_NODES, MAX_LAYOUTS, planLayout, recallLayout, rememberLayout } from './layoutMemory'
import type { GraphNode } from '../../types'

const node = (id: string, x?: number, y?: number, z?: number): GraphNode =>
  ({ id, name: `synthetic-${id}`, type: 'Domain', properties: {}, x, y, z })

afterEach(() => { clearLayouts() })

describe('remembered layouts', () => {
  it('keeps the placed nodes per project and dimension, merged over earlier runs', () => {
    rememberLayout('p1', 3, [node('a', 1, 2, 3), node('unplaced')])
    rememberLayout('p1', 3, [node('b', 4, 5, 6)])
    rememberLayout('p1', 2, [node('a', 7, 8)])
    expect(Object.fromEntries(recallLayout('p1', 3)!)).toEqual({ a: { x: 1, y: 2, z: 3 }, b: { x: 4, y: 5, z: 6 } })
    expect(Object.fromEntries(recallLayout('p1', 2)!)).toEqual({ a: { x: 7, y: 8 } })
    expect(recallLayout('p2', 3)).toBeUndefined()
  })

  it('does not take a 2D position as a 3D one', () => {
    rememberLayout('p1', 3, [node('a', 1, 2)])
    expect(recallLayout('p1', 3)?.size ?? 0).toBe(0)
  })

  it(`holds at most ${MAX_LAYOUTS} layouts, dropping the one used longest ago`, () => {
    for (let i = 0; i < MAX_LAYOUTS; i++) rememberLayout(`p${i}`, 3, [node('a', i, i, i)])
    recallLayout('p0', 3)
    rememberLayout('extra', 3, [node('a', 9, 9, 9)])
    expect(recallLayout('p0', 3)).toBeDefined()
    expect(recallLayout('p1', 3)).toBeUndefined()
    expect(recallLayout('extra', 3)).toBeDefined()
  })

  it(`holds at most ${MAX_LAYOUT_NODES} positions per layout, dropping the ones seen longest ago`, () => {
    rememberLayout('p1', 2, [node('old', 0, 0)])
    rememberLayout('p1', 2, Array.from({ length: MAX_LAYOUT_NODES }, (_, i) => node(`n${i}`, i, i)))
    const layout = recallLayout('p1', 2)!
    expect(layout.size).toBe(MAX_LAYOUT_NODES)
    expect(layout.has('old')).toBe(false)
    expect(layout.has(`n${MAX_LAYOUT_NODES - 1}`)).toBe(true)
  })
})

describe('layout plan', () => {
  const nodes = ['a', 'b', 'c', 'd'].map(id => node(id))
  const laidOut = { ids: new Set(['a', 'b', 'c', 'd']), links: 3 }

  it('lays out a graph it has never seen', () => {
    expect(planLayout(nodes, 3, null)).toBe('full')
  })

  it('holds a graph whose every node is remembered', () => {
    const remembered = new Map(nodes.map(n => [n.id, { x: 0, y: 0, z: 0 }]))
    expect(planLayout(nodes, 3, null, remembered)).toBe('hold')
  })

  it('holds a refetch that changed nothing in the structure', () => {
    expect(planLayout(nodes, 3, laidOut)).toBe('hold')
  })

  it('merges a few new nodes or links into a laid-out graph', () => {
    expect(planLayout([...nodes, node('e')], 4, laidOut)).toBe('merge')
    expect(planLayout(nodes, 4, laidOut)).toBe('merge')
  })

  it('lays out again when most nodes are new', () => {
    const fresh = ['e', 'f', 'g', 'h', 'i'].map(id => node(id))
    expect(planLayout([nodes[0], ...fresh], 5, laidOut)).toBe('full')
  })
})
