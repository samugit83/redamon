import { forwardRef, StrictMode, useEffect, useImperativeHandle } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as THREE from 'three'
import { GraphCanvas3D, LABELS_PER_PASS, PARTICLE_BURST_MS } from './GraphCanvas3D'
import { GLOW_IDLE_MS } from '../../hooks/useGraphRendering'
import type { GraphData, GraphNode } from '../../types'
import { BASE_SIZES, CHAIN_SESSION_COLORS, LINK_COLORS, LINK_SIZES, THREE_CONFIG } from '../../config'
import { getNodeSize } from '../../utils'
import { getAdaptiveForceConfig } from '../../config/graph'
import { clearLayouts, MERGE_ALPHA_DECAY, MERGE_TICKS } from './layoutMemory'

const h = vi.hoisted(() => ({
  props: {} as Record<string, unknown>,
  graph: null as unknown as ReturnType<typeof fakeGraph>,
}))
vi.mock('next/dynamic', () => ({
  default: () => forwardRef(function Graph(props, ref) {
    useEffect(() => { h.props = props }, [props])
    useImperativeHandle(ref, () => h.graph, [])
    return null
  }),
}))
// jsdom has no 2D canvas: labels draw on this stand-in, ten pixels per character.
function stubCanvas() {
  const drawn: string[] = []
  const ctx = { font: '', fillStyle: '', textBaseline: '', measureText: (text: string) => ({ width: text.length * 10 }), fillText: (text: string) => drawn.push(text) }
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(ctx as unknown as CanvasRenderingContext2D)
  return drawn
}

function fakeGraph() {
  const camera = new THREE.PerspectiveCamera()
  const controls = Object.assign(new EventTarget(), { dispose: vi.fn() })
  const renderer = { domElement: document.createElement('canvas'), dispose: vi.fn(), forceContextLoss: vi.fn() }
  const composer = { render: vi.fn(), dispose: vi.fn() }
  return {
    camera: () => camera,
    controls: () => controls,
    renderer: () => renderer,
    postProcessingComposer: () => composer,
    pauseAnimation: vi.fn(),
    resumeAnimation: vi.fn(),
    d3ReheatSimulation: vi.fn(),
    refresh: vi.fn(),
  }
}

const node = (id: string, type: string, properties: Record<string, unknown> = {}): GraphNode =>
  ({ id, name: `synthetic-${id}`, type, properties })

function graphOf(nodes: GraphNode[]): GraphData {
  return {
    projectId: 'synthetic',
    nodes,
    links: nodes.slice(1).map(n => ({ source: nodes[0].id, target: n.id, type: 'SYNTHETIC_LINK' })),
  }
}

function mount(data: GraphData, opts: { selected?: GraphNode; activeChainId?: string; showLabels?: boolean } = {}) {
  const view = render(
    <GraphCanvas3D data={data} width={800} height={600} showLabels={opts.showLabels ?? true}
      selectedNode={opts.selected ?? null} onNodeClick={vi.fn()} activeChainId={opts.activeChainId} />,
  )
  act(() => { vi.advanceTimersByTime(1000) })
  return view
}

// `three` is an untyped module here (src/types/three.d.ts), so name only what these tests touch.
interface Ring { scale: { x: number }; material: { opacity: number } }
interface NodeObject {
  position: { set: (x: number, y: number, z: number) => void }
  getObjectByName: (name: string) => { visible: boolean } | undefined
}

const engineStop = () => (h.props.onEngineStop as () => void)()
const buildNode = (n: GraphNode) => (h.props.nodeThreeObject as (node: object) => NodeObject)(n)
const label = (group: NodeObject) => group.getObjectByName('label')!
const labelShown = (group: NodeObject) => !!group.getObjectByName('label')?.visible

let drawnLabels: string[] = []
beforeEach(() => {
  vi.useFakeTimers()
  h.graph = fakeGraph()
  drawnLabels = stubCanvas()
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

describe('3D render sleep', () => {
  const composerFrames = () => h.graph.postProcessingComposer().render.mock.calls.length

  it('sleeps a settled scene once the layout stops, when nothing animates', () => {
    const view = mount(graphOf([node('a', 'Domain'), node('b', 'IP')]))
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { engineStop(); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    act(() => { vi.advanceTimersByTime(5000) })
    expect(composerFrames()).toBe(0)
    view.unmount()
  })

  const domain = node('a', 'Domain')
  it.each([
    ['a critical CVE glows', graphOf([domain, node('cve', 'CVE', { severity: 'critical' })]), {}],
    ['an exploit always glows', graphOf([domain, node('x', 'ExploitGvm')]), {}],
    ['the active chain pulses', graphOf([domain, node('s', 'ChainStep', { chain_id: 'c1' })]), { activeChainId: 'c1' }],
  ])('sleeps once the layout stops while %s, and draws the pulse at 10-15 fps', (_, data, opts) => {
    const view = mount(data, opts)
    act(() => { engineStop(); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    const before = composerFrames()
    act(() => { vi.advanceTimersByTime(2000) })
    expect(composerFrames() - before).toBeGreaterThanOrEqual(20)
    expect(composerFrames() - before).toBeLessThanOrEqual(30)
    expect(h.graph.resumeAnimation).toHaveBeenCalledOnce()
    view.unmount()
  })

  it('pulses a glow ring, then leaves it at its built pose after 30 s without activity', () => {
    const cve = node('cve', 'CVE', { severity: 'critical' })
    const view = mount(graphOf([domain, cve]))
    const ring = (buildNode(cve) as unknown as { getObjectByName: (n: string) => Ring }).getObjectByName('glowRing')
    act(() => { engineStop(); vi.advanceTimersByTime(101) })
    const seen = new Set<number>()
    for (let i = 0; i < 10; i++) {
      act(() => { vi.advanceTimersByTime(100) })
      seen.add(ring.material.opacity)
    }
    expect(seen.size).toBeGreaterThan(1)

    act(() => { vi.advanceTimersByTime(GLOW_IDLE_MS) })
    expect(ring.material.opacity).toBe(THREE_CONFIG.glowRingOpacity)
    expect(ring.scale.x).toBe(1)
    const frames = composerFrames()
    act(() => { vi.advanceTimersByTime(5000) })
    expect(composerFrames()).toBe(frames)
    view.unmount()
  })

  it('keeps particles moving for a few seconds after a selection, then sleeps', () => {
    const data = graphOf([domain, node('b', 'IP')])
    const view = mount(data)
    act(() => { engineStop(); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()

    view.rerender(<GraphCanvas3D data={data} width={800} height={600} showLabels selectedNode={domain} onNodeClick={vi.fn()} />)
    act(() => { vi.advanceTimersByTime(PARTICLE_BURST_MS - 200) })
    expect(h.graph.resumeAnimation).toHaveBeenCalledTimes(2)
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    act(() => { vi.advanceTimersByTime(300) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledTimes(2)
    expect(composerFrames()).toBe(0)
    view.unmount()
  })

  it.each([
    ['a medium CVE has no glow', graphOf([domain, node('cve', 'CVE', { severity: 'medium' })]), {}],
    ['a chain node outside the active chain', graphOf([domain, node('s', 'ChainStep', { chain_id: 'c2' })]), { activeChainId: 'c1' }],
  ])('sleeps with no pulse to draw when %s', (_, data, opts) => {
    const view = mount(data, opts)
    act(() => { engineStop(); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    act(() => { vi.advanceTimersByTime(5000) })
    expect(composerFrames()).toBe(0)
    view.unmount()
  })
})

describe('3D accessors', () => {
  // react-kapsule hands the library every prop whose identity changed, and three-forcegraph
  // rebuilds every link object when linkWidth is a new function.
  const ACCESSORS = [
    'nodeLabel', 'nodeColor', 'nodeThreeObject', 'linkLabel', 'linkColor', 'linkWidth',
    'linkDirectionalParticles', 'linkDirectionalParticleWidth', 'linkDirectionalParticleColor',
    'linkDirectionalParticleSpeed', 'onNodeClick',
  ]
  const canvas = (data: GraphData, props: { width?: number; showLabels?: boolean; selected?: GraphNode | null; onNodeClick?: () => void } = {}) => (
    <GraphCanvas3D data={data} width={props.width ?? 800} height={600} showLabels={props.showLabels ?? true}
      selectedNode={props.selected ?? null} onNodeClick={props.onNodeClick ?? onClick} />
  )
  const onClick = vi.fn()

  it('keeps every accessor across a resize and a labels toggle', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(canvas(data))
    const before = { ...h.props }
    view.rerender(canvas(data, { width: 640, showLabels: false }))
    for (const key of ACCESSORS) expect(h.props[key], key).toBe(before[key])
    view.unmount()
  })

  it('selects a node with the same linkWidth, and the links still take the selected width and colour', () => {
    const domain = node('a', 'Domain')
    const data = graphOf([domain, node('b', 'IP')])
    const view = render(canvas(data))
    const width = h.props.linkWidth as (l: object) => number
    const color = h.props.linkColor
    expect(width(data.links[0])).toBe(LINK_SIZES.defaultWidth3D)

    view.rerender(canvas(data, { selected: domain }))
    expect(h.props.linkWidth).toBe(width)
    expect(h.props.linkColor).not.toBe(color)
    expect(width(data.links[0])).toBe(LINK_SIZES.highlightedWidth3D)
    expect((h.props.linkColor as (l: object) => string)(data.links[0])).toBe(LINK_COLORS.highlighted)
    view.unmount()
  })

  it('draws arrows only on the selected node\'s links', () => {
    const [a, b, c] = [node('a', 'Domain'), node('b', 'IP'), node('c', 'IP')]
    const data: GraphData = {
      projectId: 'synthetic',
      nodes: [a, b, c],
      links: [{ source: 'a', target: 'b', type: 'SYNTHETIC_LINK' }, { source: b, target: c, type: 'SYNTHETIC_LINK' }],
    }
    const view = render(canvas(data))
    expect(h.props.linkDirectionalArrowLength).toBe(0)

    view.rerender(canvas(data, { selected: c }))
    const arrowLength = h.props.linkDirectionalArrowLength as (l: object) => number
    expect(arrowLength(data.links[0])).toBe(0)
    expect(arrowLength(data.links[1])).toBe(LINK_SIZES.arrowLength3D)

    view.rerender(canvas(data))
    expect(h.props.linkDirectionalArrowLength).toBe(0)
    view.unmount()
  })
})

describe('3D shared materials', () => {
  interface Material { transparent: boolean; forceSinglePass: boolean; side: number; color: { getHexString: () => string }; addEventListener: (t: string, f: () => void) => void; dispose: () => void }
  interface Part { material: Material; geometry: object }
  const part = (group: NodeObject, name: string) => (group.getObjectByName(name) as unknown as Part)

  it('gives two nodes of a kind and colour one opaque material and one geometry', () => {
    const nodes = [node('a', 'Domain'), node('b', 'Domain'), node('ip', 'IP')]
    const view = mount(graphOf(nodes))
    const [a, b, ip] = nodes.map(buildNode)
    expect(part(a, 'mainMesh').material).toBe(part(b, 'mainMesh').material)
    expect(part(a, 'mainMesh').geometry).toBe(part(b, 'mainMesh').geometry)
    expect(part(a, 'mainMesh').material.transparent).toBe(false)
    expect(part(a, 'selectionRing').material).toBe(part(ip, 'selectionRing').material)
    expect(part(a, 'mainMesh').material).not.toBe(part(ip, 'mainMesh').material)
    view.unmount()
  })

  it('draws every transparent ring and ghost polyhedron in a single pass', () => {
    const cves = [node('c1', 'CVE', { severity: 'critical' }), node('c2', 'CVE', { severity: 'critical' })]
    const exploit = node('x', 'ExploitGvm')
    const view = mount(graphOf([node('a', 'Domain'), ...cves, exploit]))
    const [first, second] = cves.map(buildNode)
    expect(part(first, 'glowRing').material).toBe(part(second, 'glowRing').material)
    const transparent = [part(first, 'glowRing'), part(buildNode(exploit), 'mainMesh'), part(buildNode(exploit), 'chainRing')]
    for (const { material } of transparent) {
      expect(material.transparent).toBe(true)
      expect(material.side).toBe(THREE.DoubleSide)
      expect(material.forceSinglePass).toBe(true)
    }
    view.unmount()
  })

  it('swaps a selected exploit to the selected colour without recolouring the other exploits', () => {
    const x1 = node('x1', 'ExploitGvm')
    const x2 = node('x2', 'ExploitGvm')
    const data = graphOf([node('a', 'Domain'), x1, x2])
    const view = mount(data)
    const [one, two] = [x1, x2].map(buildNode)
    const inactive = part(two, 'mainMesh').material
    expect(part(one, 'mainMesh').material).toBe(inactive)

    view.rerender(<GraphCanvas3D data={data} width={800} height={600} showLabels selectedNode={x1} onNodeClick={vi.fn()} />)
    expect(part(one, 'mainMesh').material.color.getHexString()).toBe(CHAIN_SESSION_COLORS.inactiveSelected.slice(1))
    expect(part(two, 'mainMesh').material).toBe(inactive)
    expect(inactive.color.getHexString()).toBe(CHAIN_SESSION_COLORS.inactiveFinding.slice(1))
    view.unmount()
  })

  it('outlives the library disposing a removed node, and is freed when the canvas unmounts', () => {
    const domain = node('a', 'Domain')
    const view = mount(graphOf([domain, node('b', 'Domain')]))
    const material = part(buildNode(domain), 'mainMesh').material
    const freed = vi.fn()
    material.addEventListener('dispose', freed)
    // three-forcegraph's emptyObject disposes every child of a node it drops.
    material.dispose()
    expect(freed).not.toHaveBeenCalled()
    view.unmount()
    expect(freed).toHaveBeenCalledOnce()
  })
})

describe('3D hover hit-testing', () => {
  // A ray straight down the z axis at (x, y), as the hover raycast sees a node facing the camera.
  function hitsAt(group: object, x: number, y: number) {
    const camera = new THREE.PerspectiveCamera()
    camera.position.set(x, y, 100)
    camera.updateMatrixWorld()
    const raycaster = new THREE.Raycaster(new THREE.Vector3(x, y, 100), new THREE.Vector3(0, 0, -1))
    raycaster.camera = camera
    ;(group as { updateMatrixWorld: (force: boolean) => void }).updateMatrixWorld(true)
    return (raycaster.intersectObject(group, true) as { object: { name: string } }[]).map(hit => hit.object.name)
  }
  const radius = BASE_SIZES.node3D

  it('takes hits only on the main mesh and a shown label, never on rings or wireframes', () => {
    const cve = node('cve', 'CVE', { severity: 'critical' })
    const exploit = node('x', 'ExploitGvm')
    const view = mount(graphOf([node('a', 'Domain'), cve, exploit]))
    const glowing = buildNode(cve)
    const size = radius * getNodeSize(cve)
    act(() => { engineStop() })

    expect(hitsAt(glowing, 0, 0)).toEqual(['mainMesh'])
    expect(hitsAt(glowing, size * 1.3, 0)).toEqual([])
    expect(hitsAt(glowing, size * 1.5, 0)).toEqual([])
    expect(new Set(hitsAt(buildNode(exploit), 0, 0))).toEqual(new Set(['mainMesh']))

    const labelY = size + BASE_SIZES.label3D
    expect(hitsAt(glowing, 0, labelY)).toEqual(['label'])
    label(glowing).visible = false
    expect(hitsAt(glowing, 0, labelY)).toEqual([])
    view.unmount()
  })
})

describe('3D tooltips', () => {
  // float-tooltip writes a string label with innerHTML (d3 selection.html).
  const asTooltip = (html: string) => { const el = document.createElement('div'); el.innerHTML = html; return el }

  it('shows a scanned name and a link type as text, never as markup', () => {
    const payload = '<img src=x onerror=alert(1)>'
    const hostile = node('h', `${payload}&"'`)
    hostile.name = payload
    const data = graphOf([node('a', 'Domain'), hostile])
    data.links[0].type = `<b>${payload}</b>`
    const view = mount(data)
    const nodeTip = asTooltip((h.props.nodeLabel as (n: object) => string)(hostile))
    expect(nodeTip.querySelector('img')).toBeNull()
    expect(nodeTip.textContent).toBe(`${payload} (${payload}&"')`)
    const linkTip = asTooltip((h.props.linkLabel as (l: object) => string)(data.links[0]))
    expect(linkTip.querySelector('img, b')).toBeNull()
    expect(linkTip.textContent).toBe(`<b>${payload}</b>`)
    view.unmount()
  })
})

describe('3D teardown', () => {
  it('pauses while inactive and keeps the renderer and controls, then frees them on unmount', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const canvas = (active: boolean, d = data) => (
      <GraphCanvas3D data={d} width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} active={active} />
    )
    const view = render(canvas(true))
    act(() => { vi.advanceTimersByTime(1000) })
    h.graph.resumeAnimation.mockClear()

    view.rerender(canvas(false))
    expect(h.graph.pauseAnimation).toHaveBeenCalled()
    view.rerender(canvas(false, graphOf([node('a', 'Domain'), node('b', 'IP'), node('c', 'IP')])))
    act(() => { vi.advanceTimersByTime(5000) })
    expect(h.graph.resumeAnimation).not.toHaveBeenCalled()
    expect(h.graph.renderer().dispose).not.toHaveBeenCalled()
    expect(h.graph.controls().dispose).not.toHaveBeenCalled()

    view.rerender(canvas(true))
    act(() => { vi.advanceTimersByTime(1) })
    expect(h.graph.resumeAnimation).toHaveBeenCalled()
    view.unmount()
    act(() => { vi.advanceTimersByTime(1) })
    expect(h.graph.renderer().dispose).toHaveBeenCalledOnce()
    expect(h.graph.controls().dispose).toHaveBeenCalledOnce()
  })

  it('under StrictMode, releases the renderer and the controls only on the real unmount', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(
      <StrictMode>
        <GraphCanvas3D data={data} width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} />
      </StrictMode>,
    )
    act(() => { vi.advanceTimersByTime(1000) })
    const renderer = h.graph.renderer()
    expect(renderer.dispose).not.toHaveBeenCalled()
    expect(h.graph.controls().dispose).not.toHaveBeenCalled()
    view.unmount()
    act(() => { vi.advanceTimersByTime(1) })
    expect(h.graph.controls().dispose).toHaveBeenCalledOnce()
    expect(renderer.dispose).toHaveBeenCalledOnce()
    expect(renderer.forceContextLoss).toHaveBeenCalledOnce()
  })
})

describe('3D labels without a per-frame loop', () => {
  it('follows camera distance on camera changes, and hides every label when labels are off', () => {
    const data = graphOf([node('near', 'Domain'), node('far', 'IP')])
    const view = mount(data)
    const near = buildNode(data.nodes[0])
    const far = buildNode(data.nodes[1])
    near.position.set(0, 0, 100)
    far.position.set(0, 0, 1000)

    act(() => { engineStop() })
    expect(labelShown(near)).toBe(true)
    expect(labelShown(far)).toBe(false)

    h.graph.camera().position.set(0, 0, 900)
    act(() => { h.graph.controls().dispatchEvent(new Event('change')) })
    expect(labelShown(near)).toBe(false)
    expect(labelShown(far)).toBe(true)

    view.rerender(
      <GraphCanvas3D data={data} width={800} height={600} showLabels={false}
        selectedNode={null} onNodeClick={vi.fn()} />,
    )
    expect(labelShown(near)).toBe(false)
    expect(labelShown(far)).toBe(false)
    view.unmount()
  })

  it('builds a label only once its node is in range with labels on, draws it once, and keeps it', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(
      <GraphCanvas3D data={data} width={800} height={600} showLabels={false} selectedNode={null} onNodeClick={vi.fn()} />,
    )
    act(() => { vi.advanceTimersByTime(1000) })
    const near = buildNode(data.nodes[0])
    const far = buildNode(data.nodes[1])
    far.position.set(0, 0, 1000)
    act(() => { engineStop() })
    expect(near.getObjectByName('label')).toBeUndefined()
    expect(drawnLabels).toEqual([])

    view.rerender(
      <GraphCanvas3D data={data} width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} />,
    )
    const built = label(near)
    expect(built.visible).toBe(true)
    expect(far.getObjectByName('label')).toBeUndefined()
    act(() => { h.graph.controls().dispatchEvent(new Event('change')) })
    expect(label(near)).toBe(built)
    expect(drawnLabels).toEqual(['synthetic-a'])
    view.unmount()
  })

  it('draws labels that come into range together a batch per frame', () => {
    const nodes = Array.from({ length: LABELS_PER_PASS + 20 }, (_, i) => node(`n${i}`, 'IP'))
    const view = mount(graphOf(nodes))
    const groups = nodes.map(buildNode)
    act(() => { engineStop() })
    expect(groups.filter(labelShown)).toHaveLength(LABELS_PER_PASS)
    act(() => { vi.advanceTimersByTime(1) })
    expect(groups.filter(labelShown)).toHaveLength(nodes.length)
    view.unmount()
  })
})

describe('3D layout across mounts and live data', () => {
  afterEach(() => { clearLayouts() })
  const normal = getAdaptiveForceConfig(3)
  const canvas = (data: GraphData, layoutCacheKey?: string) => (
    <GraphCanvas3D data={data} width={800} height={600} showLabels={false} selectedNode={null} onNodeClick={vi.fn()}
      layoutCacheKey={layoutCacheKey} />
  )
  /** What the force simulation leaves on the node objects once it settles. */
  const settleAt = (data: GraphData) => {
    data.nodes.forEach((n, i) => { n.x = i * 10; n.y = i; n.z = -i })
    act(() => { engineStop() })
  }
  /** The same graph as a fresh fetch delivers it, after the page remounted. */
  const refetched = (data: GraphData): GraphData => ({
    ...data,
    nodes: data.nodes.map(n => ({ id: n.id, name: n.name, type: n.type, properties: n.properties })),
    links: data.links.map(link => ({ ...link })),
  })
  const positions = (data: GraphData) => data.nodes.map(n => [n.x, n.y, n.z])

  it('puts every node back where it settled for the same project, and does not lay it out again', () => {
    const first = graphOf([node('a', 'Domain'), node('b', 'IP'), node('c', 'IP')])
    const view = render(canvas(first, 'project-1'))
    act(() => { vi.advanceTimersByTime(1000) })
    settleAt(first)
    view.unmount()

    h.graph = fakeGraph()
    const again = refetched(first)
    const back = render(canvas(again, 'project-1'))
    expect(positions(again)).toEqual(positions(first))
    expect(h.props).toMatchObject({ warmupTicks: 0, cooldownTicks: 0 })
    act(() => { vi.advanceTimersByTime(1000) })
    expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
    act(() => { engineStop() })
    expect(h.props).toMatchObject({ warmupTicks: normal.warmupTicks, cooldownTicks: normal.cooldownTicks })
    back.unmount()
  })

  it('lays another project out from scratch', () => {
    const first = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(canvas(first, 'project-1'))
    act(() => { vi.advanceTimersByTime(1000) })
    settleAt(first)
    view.unmount()

    h.graph = fakeGraph()
    const other = refetched(first)
    const elsewhere = render(canvas(other, 'project-2'))
    expect(other.nodes.every(n => n.x === undefined)).toBe(true)
    expect(h.props).toMatchObject({ warmupTicks: normal.warmupTicks, cooldownTicks: normal.cooldownTicks })
    act(() => { vi.advanceTimersByTime(1000) })
    expect(h.graph.d3ReheatSimulation).toHaveBeenCalledOnce()
    elsewhere.unmount()
  })

  it('merges a live scan\'s new node without a warm-up or a reheat, then hands back the normal run', () => {
    const nodes = [node('a', 'Domain'), node('b', 'IP'), node('c', 'IP')]
    const data = graphOf(nodes)
    const view = render(canvas(data))
    act(() => { vi.advanceTimersByTime(1000) })
    settleAt(data)
    h.graph.d3ReheatSimulation.mockClear()
    const before = positions(data)

    const grown = graphOf([...nodes, node('d', 'IP')])
    view.rerender(canvas(grown))
    expect(h.props).toMatchObject({ warmupTicks: 0, cooldownTicks: MERGE_TICKS, d3AlphaDecay: MERGE_ALPHA_DECAY })
    act(() => { vi.advanceTimersByTime(1000) })
    expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
    expect(positions(data)).toEqual(before)

    act(() => { engineStop() })
    expect(h.props).toMatchObject({ warmupTicks: normal.warmupTicks, cooldownTicks: normal.cooldownTicks })
    expect(h.props.d3AlphaDecay).not.toBe(MERGE_ALPHA_DECAY)
    view.unmount()
  })

  it('holds a settled layout still through a refetch that changed no structure', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(canvas(data))
    act(() => { vi.advanceTimersByTime(1000) })
    settleAt(data)
    view.rerender(canvas({ ...data }))
    expect(h.props).toMatchObject({ warmupTicks: 0, cooldownTicks: 0 })
    view.unmount()
  })

  it('carries on a first layout still running when a refetch arrives', () => {
    const data = graphOf([node('a', 'Domain'), node('b', 'IP')])
    const view = render(canvas(data))
    act(() => { vi.advanceTimersByTime(100) })
    view.rerender(canvas({ ...data }))
    expect(h.props).toMatchObject({ warmupTicks: normal.warmupTicks, cooldownTicks: normal.cooldownTicks })
    view.unmount()
  })
})
