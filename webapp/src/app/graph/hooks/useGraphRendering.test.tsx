import { act, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GLOW_IDLE_MS, useGraphRendering, type GlowAnimation } from './useGraphRendering'

function fixture() {
  const canvas = document.createElement('canvas')
  const controls = Object.assign(new EventTarget(), { dispose: vi.fn() })
  // three-render-objects hands back the same renderer, scene and composer on every call.
  const renderer = { domElement: canvas, dispose: vi.fn(), forceContextLoss: vi.fn() }
  const scene = {}
  const composer = { render: vi.fn(), dispose: vi.fn() }
  const graph = {
    pauseAnimation: vi.fn(),
    resumeAnimation: vi.fn(),
    d3ReheatSimulation: vi.fn(),
    renderer: () => renderer,
    controls: () => controls,
    scene: () => scene,
    postProcessingComposer: () => composer,
  }
  return { graph, canvas, controls, renderer, scene, composer }
}
function hidden(value: boolean) {
  Object.defineProperty(document, 'hidden', { configurable: true, value })
  document.dispatchEvent(new Event('visibilitychange'))
}

function reducedMotion(matches: boolean) {
  vi.stubGlobal('matchMedia', vi.fn((query: string) => ({ matches, media: query })))
}

beforeEach(() => { vi.useFakeTimers(); hidden(false) })
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals() })

function mount({ glowing = false, pauseWhenIdle = true } = {}) {
  const f = fixture()
  const labels = vi.fn()
  const glow = { frame: vi.fn(), rest: vi.fn() }
  const hook = renderHook(({ pulse }: { pulse: GlowAnimation | null }) => useGraphRendering(pauseWhenIdle, labels, pulse), {
    initialProps: { pulse: glowing ? glow : null },
  })
  act(() => { hook.result.current.bindGraphRef.current = f.graph })
  act(() => { vi.advanceTimersByTime(101) })
  f.graph.pauseAnimation.mockClear()
  f.graph.resumeAnimation.mockClear()
  return { ...f, ...hook, labels, glow }
}
/** Engine stopped and the idle grace elapsed: the library loop sleeps. */
function settle(h: ReturnType<typeof mount>) {
  act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(101) })
}

describe('graph rendering lifecycle', () => {
  it('observes delayed dynamic attachment and sleeps after the last layout frame', () => {
    const h = mount()
    expect(h.result.current.graphRef.current).toBe(h.graph)
    act(() => { h.result.current.onEngineTick(); vi.advanceTimersByTime(500) })
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { h.result.current.onEngineStop() })
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    expect(vi.getTimerCount()).toBe(0)
    h.unmount()
  })

  it.each([true, false])('suspends glowing and plain graphs in hidden tabs (glowing=%s)', glowing => {
    const h = mount({ glowing })
    act(() => { hidden(true) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    h.glow.frame.mockClear()
    act(() => { h.result.current.invalidate(true); vi.advanceTimersByTime(1000) })
    expect(h.graph.resumeAnimation).not.toHaveBeenCalled()
    expect(h.glow.frame).not.toHaveBeenCalled()
    expect(h.composer.render).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
    act(() => { hidden(false); vi.advanceTimersByTime(1) })
    expect(h.graph.resumeAnimation).toHaveBeenCalledOnce()
    expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(1000) })
    expect(h.glow.frame.mock.calls.length > 0).toBe(glowing)
    h.unmount()
  })

  it('does not reheat layout on initial attachment, tab visibility, or ordinary invalidation', () => {
    const h = mount()
    act(() => { h.result.current.invalidate(); hidden(true); hidden(false); vi.advanceTimersByTime(101) })
    expect(h.graph.d3ReheatSimulation).not.toHaveBeenCalled()
    h.unmount()
  })

  it('does not start a hidden-mounted graph until visible', () => {
    act(() => hidden(true))
    const f = fixture()
    const h = renderHook(() => useGraphRendering(true))
    act(() => { h.result.current.bindGraphRef.current = f.graph; vi.advanceTimersByTime(1000) })
    expect(f.graph.resumeAnimation).not.toHaveBeenCalled()
    expect(f.graph.pauseAnimation).toHaveBeenCalledOnce()
    act(() => { hidden(false); vi.advanceTimersByTime(1) })
    expect(f.graph.resumeAnimation).toHaveBeenCalledOnce()
    h.unmount()
  })

  it('sleeps a glowing scene once idle, and draws its pulse through the composer at 10-15 fps', () => {
    const h = mount({ glowing: true })
    settle(h)
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    h.composer.render.mockClear()
    h.glow.frame.mockClear()
    act(() => { vi.advanceTimersByTime(3000) })
    expect(h.composer.render.mock.calls.length).toBeGreaterThanOrEqual(30)
    expect(h.composer.render.mock.calls.length).toBeLessThanOrEqual(45)
    expect(h.glow.frame).toHaveBeenCalledTimes(h.composer.render.mock.calls.length)
    expect(h.graph.resumeAnimation).not.toHaveBeenCalled()
    h.unmount()
  })

  it('never draws a second frame while the library loop is awake', () => {
    const h = mount({ glowing: true })
    act(() => { h.controls.dispatchEvent(new Event('start')); vi.advanceTimersByTime(1000) })
    expect(h.glow.frame.mock.calls.length).toBeGreaterThanOrEqual(10)
    expect(h.composer.render).not.toHaveBeenCalled()
    h.unmount()
  })

  it('rests the pulse 30 s after the last activity, and resumes it on a pointer event or new data', () => {
    const h = mount({ glowing: true })
    settle(h)
    act(() => { vi.advanceTimersByTime(GLOW_IDLE_MS) })
    expect(h.glow.rest).toHaveBeenCalledOnce()
    expect(vi.getTimerCount()).toBe(0)
    h.composer.render.mockClear()
    act(() => { vi.advanceTimersByTime(10_000) })
    expect(h.composer.render).not.toHaveBeenCalled()

    act(() => { h.canvas.dispatchEvent(new Event('pointermove')); vi.advanceTimersByTime(1000) })
    expect(h.glow.frame).toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(GLOW_IDLE_MS) })
    expect(h.glow.rest).toHaveBeenCalledTimes(2)

    h.glow.frame.mockClear()
    act(() => { h.result.current.invalidate(true); h.result.current.onEngineStop(); vi.advanceTimersByTime(1000) })
    expect(h.glow.frame).toHaveBeenCalled()
    h.unmount()
  })

  it('runs no pulse loop under prefers-reduced-motion', () => {
    reducedMotion(true)
    const h = mount({ glowing: true })
    settle(h)
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    act(() => { h.canvas.dispatchEvent(new Event('pointermove')); vi.advanceTimersByTime(1000) })
    expect(h.glow.frame).not.toHaveBeenCalled()
    expect(h.composer.render).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
    h.unmount()
  })

  it('starts the pulse when a glow appears and lets it go with it', () => {
    const h = mount()
    settle(h)
    const glow = { frame: vi.fn(), rest: vi.fn() }
    h.rerender({ pulse: glow })
    act(() => { vi.advanceTimersByTime(1000) })
    expect(glow.frame).toHaveBeenCalled()
    h.rerender({ pulse: null })
    act(() => { vi.advanceTimersByTime(1000) })
    glow.frame.mockClear()
    act(() => { vi.advanceTimersByTime(1000) })
    expect(glow.frame).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
    h.unmount()
  })

  it('keeps the library loop awake for a keepAwake burst, then sleeps', () => {
    const h = mount()
    settle(h)
    h.graph.pauseAnimation.mockClear()
    act(() => { h.result.current.keepAwake(3000); vi.advanceTimersByTime(2900) })
    expect(h.graph.resumeAnimation).toHaveBeenCalledOnce()
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    expect(vi.getTimerCount()).toBe(0)
    h.unmount()
  })

  it('wakes for pointer hover, pan/zoom inertia, and programmatic camera changes', () => {
    const h = mount()
    act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(101) })
    act(() => { h.canvas.dispatchEvent(new Event('pointermove')); vi.advanceTimersByTime(1) })
    expect(h.graph.resumeAnimation).toHaveBeenCalledOnce()
    h.graph.pauseAnimation.mockClear()
    act(() => { h.controls.dispatchEvent(new Event('start')); vi.advanceTimersByTime(1000) })
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { h.controls.dispatchEvent(new Event('end')); vi.advanceTimersByTime(50) })
    act(() => { h.controls.dispatchEvent(new Event('change')); vi.advanceTimersByTime(50) })
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => vi.advanceTimersByTime(52))
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    expect(h.labels).toHaveBeenCalled()
    h.unmount()
  })

  it('wakes a sleeping graph for live data and waits for the new layout to settle', () => {
    const h = mount()
    act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(101) })
    h.graph.pauseAnimation.mockClear()
    act(() => { h.result.current.invalidate(true); vi.advanceTimersByTime(500) })
    expect(h.graph.resumeAnimation).toHaveBeenCalledOnce()
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    h.unmount()
  })

  it('leaves visible 2D idle redraw decisions to force-graph', () => {
    const h = mount({ pauseWhenIdle: false })
    act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(1000) })
    expect(h.graph.pauseAnimation).not.toHaveBeenCalled()
    act(() => hidden(true))
    expect(h.graph.pauseAnimation).toHaveBeenCalledOnce()
    h.unmount()
  })

  it('does not keep rendering after a drag loses focus or the tab is hidden', () => {
    const h = mount()
    act(() => { h.result.current.onEngineStop(); vi.advanceTimersByTime(101) })
    act(() => { h.controls.dispatchEvent(new Event('start')); vi.advanceTimersByTime(1) })
    act(() => { window.dispatchEvent(new Event('blur')); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledTimes(2)
    act(() => { h.controls.dispatchEvent(new Event('start')); hidden(true); hidden(false); vi.advanceTimersByTime(101) })
    expect(h.graph.pauseAnimation).toHaveBeenCalledTimes(4)
    h.unmount()
  })

  it('releases the controls, composer, renderer and window.scene once the graph unmounts', () => {
    const h = mount()
    const globals = window as unknown as { scene?: unknown }
    globals.scene = h.scene
    act(() => vi.advanceTimersByTime(1000))
    expect(h.renderer.dispose).not.toHaveBeenCalled()
    h.unmount()
    act(() => vi.advanceTimersByTime(1))
    expect(h.controls.dispose).toHaveBeenCalledOnce()
    expect(h.composer.dispose).toHaveBeenCalledOnce()
    expect(h.renderer.dispose).toHaveBeenCalledOnce()
    expect(h.renderer.forceContextLoss).toHaveBeenCalledOnce()
    expect(globals.scene).toBeUndefined()
  })

  it('leaves window.scene to a newer graph that replaced it', () => {
    const h = mount()
    const globals = window as unknown as { scene?: unknown }
    const newer = {}
    globals.scene = newer
    h.unmount()
    act(() => vi.advanceTimersByTime(1))
    expect(h.renderer.dispose).toHaveBeenCalledOnce()
    expect(globals.scene).toBe(newer)
    delete globals.scene
  })

  it('keeps the renderer when the same graph is handed back, as a StrictMode re-run does', () => {
    const h = mount()
    act(() => {
      h.result.current.bindGraphRef.current = null
      h.result.current.bindGraphRef.current = { ...h.graph }
    })
    act(() => vi.advanceTimersByTime(1000))
    expect(h.renderer.dispose).not.toHaveBeenCalled()
    expect(h.controls.dispose).not.toHaveBeenCalled()
    h.unmount()
    act(() => vi.advanceTimersByTime(1))
    expect(h.renderer.dispose).toHaveBeenCalledOnce()
  })

  it.each([true, false])('pauses a mounted but inactive canvas without freeing it, and resumes when shown (glowing=%s)', glowing => {
    const f = fixture()
    const glow = { frame: vi.fn(), rest: vi.fn() }
    const hook = renderHook(({ active }: { active: boolean }) => useGraphRendering(true, undefined, glowing ? glow : null, active), {
      initialProps: { active: true },
    })
    act(() => { hook.result.current.bindGraphRef.current = f.graph; vi.advanceTimersByTime(101) })
    f.graph.resumeAnimation.mockClear()

    hook.rerender({ active: false })
    expect(f.graph.pauseAnimation).toHaveBeenCalled()
    glow.frame.mockClear()
    act(() => { hook.result.current.invalidate(true); hook.result.current.keepAwake(1000); vi.advanceTimersByTime(5000) })
    expect(f.graph.resumeAnimation).not.toHaveBeenCalled()
    expect(glow.frame).not.toHaveBeenCalled()
    expect(f.composer.render).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
    expect(f.renderer.dispose).not.toHaveBeenCalled()
    expect(f.controls.dispose).not.toHaveBeenCalled()

    hook.rerender({ active: true })
    act(() => { vi.advanceTimersByTime(1) })
    expect(f.graph.resumeAnimation).toHaveBeenCalledOnce()
    act(() => { vi.advanceTimersByTime(1000) })
    expect(glow.frame.mock.calls.length > 0).toBe(glowing)

    hook.unmount()
    act(() => { vi.advanceTimersByTime(1) })
    expect(f.renderer.dispose).toHaveBeenCalledOnce()
    expect(f.controls.dispose).toHaveBeenCalledOnce()
  })

  it('cleans listeners and pending callbacks across repeated mount/unmount', () => {
    for (let i = 0; i < 5; i++) {
      const h = mount({ glowing: i % 2 === 0 })
      act(() => h.result.current.invalidate())
      h.unmount()
      h.graph.resumeAnimation.mockClear()
      act(() => {
        h.controls.dispatchEvent(new Event('change'))
        h.canvas.dispatchEvent(new Event('pointermove'))
        hidden(true); hidden(false)
        vi.advanceTimersByTime(1000)
      })
      expect(h.graph.resumeAnimation).not.toHaveBeenCalled()
      expect(vi.getTimerCount()).toBe(0)
    }
  })
})
