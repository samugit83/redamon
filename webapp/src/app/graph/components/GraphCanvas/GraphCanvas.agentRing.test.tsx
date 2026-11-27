/**
 * A Vulnerability the RedAmon agent recorded itself keeps its severity red and
 * gains a ring in the ChainFinding orange, in 2D and 3D; a scanner's
 * Vulnerability gets none. EVIDENCES links take the chain-link colour until
 * their node is selected.
 */
import { forwardRef, useEffect, useImperativeHandle } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as THREE from 'three'
import { GraphCanvas2D } from './GraphCanvas2D'
import { GraphCanvas3D } from './GraphCanvas3D'
import { AGENT_FINDING_COLORS, LINK_COLORS, NODE_COLORS, SEVERITY_COLORS_VULN } from '../../config'
import { getLinkColor, getLinkColor2D } from '../../utils/linkHelpers'
import type { GraphData, GraphNode } from '../../types'

const h = vi.hoisted(() => ({ props: {} as Record<string, unknown>, graph: null as unknown }))
vi.mock('next/dynamic', () => ({
  default: () => forwardRef(function Graph(props, ref) {
    useEffect(() => { h.props = props }, [props])
    useImperativeHandle(ref, () => h.graph, [])
    return null
  }),
}))
vi.mock('three-spritetext', async () => {
  const { Object3D } = await import('three')
  return { default: class extends Object3D { dispose() {} } }
})

const agentVuln: GraphNode = { id: 'a', name: 'agent finding', type: 'Vulnerability', properties: { source: 'agent', severity: 'medium' } }
const scannerVuln: GraphNode = { id: 's', name: 'scanner finding', type: 'Vulnerability', properties: { source: 'nuclei', severity: 'medium' } }
const data: GraphData = { projectId: 'synthetic', nodes: [agentVuln, scannerVuln], links: [] }

beforeEach(() => {
  vi.useFakeTimers()
  const camera = new THREE.PerspectiveCamera()
  h.graph = {
    camera: () => camera, controls: () => new EventTarget(), renderer: () => ({ domElement: document.createElement('canvas') }),
    pauseAnimation: vi.fn(), resumeAnimation: vi.fn(), d3ReheatSimulation: vi.fn(), refresh: vi.fn(), zoom: () => 1,
  }
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => { vi.useRealTimers() })

it('the ring is the ChainFinding orange', () => {
  expect(AGENT_FINDING_COLORS.agentFindingRing).toBe(NODE_COLORS.ChainFinding)
})

describe('2D', () => {
  /** The stroke colours a node draws, at each stroke() call. */
  function strokes(node: GraphNode) {
    const seen: string[] = []
    const ctx = new Proxy({ strokeStyle: '', fillStyle: '' } as Record<string, unknown>, {
      get: (t, k) => (k === 'stroke' ? () => seen.push(String(t.strokeStyle))
        : k in t ? t[k as string] : () => ({ addColorStop: () => {} })),
      set: (t, k, v) => { t[k as string] = v; return true },
    })
    ;(h.props.nodeCanvasObject as (n: object, c: unknown, s: number) => void)({ ...node, x: 0, y: 0 }, ctx, 1)
    return seen
  }

  it('draws the agent ring on an agent finding, over its severity fill, and none on a scanner\'s', () => {
    const view = render(<GraphCanvas2D data={data} width={800} height={600} showLabels={false} selectedNode={null} onNodeClick={vi.fn()} />)
    expect(strokes(agentVuln)).toContain(AGENT_FINDING_COLORS.agentFindingRing)
    expect(strokes(scannerVuln)).not.toContain(AGENT_FINDING_COLORS.agentFindingRing)
    view.unmount()
  })
})

describe('3D', () => {
  interface NodeObject { getObjectByName: (name: string) => { material: { color: { getHexString: () => string } } } | undefined }
  const build = (n: GraphNode) => (h.props.nodeThreeObject as (node: object) => NodeObject)(n)

  it('builds the agent ring on an agent finding, and keeps its severity colour on the sphere', () => {
    const view = render(<GraphCanvas3D data={data} width={800} height={600} showLabels={false} selectedNode={null} onNodeClick={vi.fn()} />)
    act(() => { vi.advanceTimersByTime(1000) })
    const ring = build(agentVuln).getObjectByName('agentFindingRing')
    expect(ring).toBeDefined()
    expect(ring!.material.color.getHexString()).toBe(AGENT_FINDING_COLORS.agentFindingRing.slice(1))
    expect(build(agentVuln).getObjectByName('mainMesh')!.material.color.getHexString()).toBe(SEVERITY_COLORS_VULN.medium.slice(1))
    expect(build(scannerVuln).getObjectByName('agentFindingRing')).toBeUndefined()
    view.unmount()
  })
})

describe('EVIDENCES links', () => {
  const evidences = { source: 'cf', target: 'a', type: 'EVIDENCES' }
  it('take the chain-link colour, and the highlight when their node is selected', () => {
    expect(getLinkColor(evidences)).toBe(LINK_COLORS.chainLink)
    expect(getLinkColor(evidences, 'elsewhere')).toBe(LINK_COLORS.chainLink)
    expect(getLinkColor(evidences, 'a')).toBe(LINK_COLORS.highlighted)
    expect(getLinkColor2D(evidences, undefined, true)).toBe(LINK_COLORS.chainLink)
    expect(getLinkColor({ source: 'x', target: 'y', type: 'HAS_VULNERABILITY' })).toBe(LINK_COLORS.default)
  })
})
