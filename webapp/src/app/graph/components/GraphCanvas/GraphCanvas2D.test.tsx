import { forwardRef, useImperativeHandle, useEffect } from 'react'
import { act, cleanup, render } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { GraphCanvas2D } from './GraphCanvas2D'
import type { GraphNode } from '../../types'

const h = vi.hoisted(() => ({
  props: {} as Record<string, unknown>,
  graph: { pauseAnimation: vi.fn(), resumeAnimation: vi.fn(), d3ReheatSimulation: vi.fn(), d3Force: vi.fn(), zoom: () => 1 },
}))
vi.mock('next/dynamic', () => ({
  default: () => forwardRef(function Graph(props, ref) {
    useEffect(() => { h.props = props }, [props])
    useImperativeHandle(ref, () => h.graph, [])
    return null
  }),
}))
beforeEach(() => {
  vi.useFakeTimers()
  vi.clearAllMocks()
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
})
afterEach(() => { cleanup(); vi.useRealTimers() })

it('shows a scanned name and a link type as text, never as markup', () => {
  // force-graph's float-tooltip writes a string label with innerHTML (d3 selection.html).
  const asTooltip = (html: string) => { const el = document.createElement('div'); el.innerHTML = html; return el }
  const payload = '<img src=x onerror=alert(1)>'
  const hostile = { id: 'h', name: payload, type: `${payload}&"'`, properties: {} }
  const link = { source: 'h', target: 'h', type: `<b>${payload}</b>` }
  const data = { projectId: 'synthetic', nodes: [hostile], links: [link] }
  const view = render(<GraphCanvas2D data={data} width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} />)
  const nodeTip = asTooltip((h.props.nodeLabel as (n: object) => string)(hostile))
  expect(nodeTip.querySelector('img')).toBeNull()
  expect(nodeTip.textContent).toBe(`${payload} (${payload}&"')`)
  const linkTip = asTooltip((h.props.linkLabel as (l: object) => string)(link))
  expect(linkTip.querySelector('img, b')).toBeNull()
  expect(linkTip.textContent).toBe(`<b>${payload}</b>`)
  view.unmount()
})

it('runs no frame loop of its own for a glowing graph, and still draws the glow on a redraw', () => {
  const raf = vi.spyOn(window, 'requestAnimationFrame')
  const critical = { id: 'cve', name: 'Synthetic CVE', type: 'CVE', properties: { severity: 'critical' } }
  const data = { projectId: 'synthetic', nodes: [critical], links: [] }
  const view = render(<GraphCanvas2D data={data} width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} />)
  act(() => { vi.advanceTimersByTime(1000) })
  expect(raf).not.toHaveBeenCalled()

  const gradient = { addColorStop: vi.fn() }
  const fills: unknown[] = []
  const ctx = new Proxy({ createRadialGradient: () => gradient } as Record<string, unknown>, {
    get: (t, k) => (k === 'fill' ? () => fills.push(t.fillStyle) : k in t ? t[k as string] : () => {}),
    set: (t, k, v) => { t[k as string] = v; return true },
  })
  ;(h.props.nodeCanvasObject as (n: object, c: unknown, s: number) => void)({ ...critical, x: 0, y: 0 }, ctx, 1)
  expect(fills).toContain(gradient)
  view.unmount()
  raf.mockRestore()
})

it('keeps the existing 2D redraw policy even with severity glow or an active chain', () => {
  const data = {
    projectId: 'synthetic',
    nodes: [
      { id: 'cve', name: 'Synthetic CVE', type: 'CVE', properties: { severity: 'critical' } },
      { id: 'chain', name: 'Synthetic chain', type: 'AttackChain', properties: { chain_id: 'synthetic-chain' } },
    ],
    links: [{ source: 'cve', target: 'chain', type: 'RELATES_TO' }],
  }
  const view = render(<GraphCanvas2D data={data} width={800} height={600} showLabels selectedNode={data.nodes[0]} onNodeClick={vi.fn()} activeChainId="synthetic-chain" />)
  expect(h.props.autoPauseRedraw).toBeUndefined()
  expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
  expect((h.props.linkDirectionalParticles as (link: object) => number)(data.links[0])).toBeGreaterThan(0)
  act(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true })
    document.dispatchEvent(new Event('visibilitychange'))
  })
  expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
  view.unmount()
  expect(vi.getTimerCount()).toBe(0)
})

it('puts a remounted 2D graph back where it settled for the same project, without a new layout run', () => {
  const nodes = () => [
    { id: 'a', name: 'synthetic-a', type: 'Domain', properties: {} },
    { id: 'b', name: 'synthetic-b', type: 'IP', properties: {} },
  ] as GraphNode[]
  const first = { projectId: 'synthetic', nodes: nodes(), links: [{ source: 'a', target: 'b', type: 'SYNTHETIC_LINK' }] }
  const canvas = (data: typeof first) => (
    <GraphCanvas2D data={data} width={800} height={600} showLabels={false} selectedNode={null} onNodeClick={vi.fn()} layoutCacheKey="project-2d" />
  )
  const view = render(canvas(first))
  act(() => { vi.advanceTimersByTime(1000) })
  first.nodes.forEach((n, i) => { n.x = 40 * i; n.y = 10 + i })
  act(() => { (h.props.onEngineStop as () => void)() })
  view.unmount()

  vi.clearAllMocks()
  const again = { ...first, nodes: nodes(), links: [{ source: 'a', target: 'b', type: 'SYNTHETIC_LINK' }] }
  const back = render(canvas(again))
  expect(again.nodes.map(n => [n.x, n.y])).toEqual([[0, 10], [40, 11]])
  expect(h.props).toMatchObject({ warmupTicks: 0, cooldownTicks: 0 })
  act(() => { vi.advanceTimersByTime(1000) })
  expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
  back.unmount()
})
