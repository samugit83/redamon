import { forwardRef, useImperativeHandle, useEffect } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { GraphCanvas2D } from './GraphCanvas2D'

const h = vi.hoisted(() => ({
  props: {} as Record<string, unknown>,
  graph: { pauseAnimation: vi.fn(), resumeAnimation: vi.fn(), d3ReheatSimulation: vi.fn(), zoom: () => 1 },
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
afterEach(() => { vi.useRealTimers() })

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
