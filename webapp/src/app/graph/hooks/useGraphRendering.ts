import { useCallback, useEffect, useRef, useState, useMemo } from 'react'

export interface GraphInstance {
  camera?: () => { position: { distanceTo: (point: { x: number; y: number; z: number }) => number } }
  pauseAnimation: () => unknown
  resumeAnimation: () => unknown
  renderer?: () => { domElement: HTMLElement; dispose?: () => void; forceContextLoss?: () => void }
  controls?: () => {
    addEventListener: (type: string, listener: () => void) => void
    removeEventListener: (type: string, listener: () => void) => void
    dispose?: () => void
  }
  scene?: () => unknown
  postProcessingComposer?: () => { render: () => void; dispose?: () => void } | undefined
}

interface RenderActions {
  wake: (layoutChanged?: boolean) => void
  stop: () => void
  tick: () => void
}

const NO_ACTIONS: RenderActions = { wake: () => {}, stop: () => {}, tick: () => {} }

/**
 * Frees what 3d-force-graph's destructor leaves behind: it only pauses and empties the data.
 * The TrackballControls' window key listeners reach the canvas, and the canvas's parent chain
 * the whole detached page, so without this every /graph visit leaked its DOM, a live WebGL
 * context and the renderer's last frame. three-render-objects also parks the scene on
 * window.scene.
 */
function releaseGraph(graph: GraphInstance) {
  graph.controls?.()?.dispose?.()
  graph.postProcessingComposer?.()?.dispose?.()
  const renderer = graph.renderer?.()
  renderer?.dispose?.()
  renderer?.forceContextLoss?.()
  const globals = window as unknown as { scene?: unknown }
  if (graph.scene && globals.scene === graph.scene()) delete globals.scene
}

/** Keep the library's own interaction/simulation loop, but let static 3D scenes sleep. */
export function useGraphRendering(
  continuous: boolean,
  pauseWhenIdle: boolean,
  onCameraChange?: (graph: GraphInstance) => void,
) {
  // The two graph packages expose different imperative APIs.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const graphRef = useRef<any>(null)
  const [instance, setInstance] = useState<GraphInstance | null>(null)
  const continuousRef = useRef(continuous)
  const cameraChangeRef = useRef(onCameraChange)
  const actions = useRef<RenderActions>(NO_ACTIONS)
  const pendingRelease = useRef<{ renderer: unknown; timer: ReturnType<typeof setTimeout> } | null>(null)
  continuousRef.current = continuous
  cameraChangeRef.current = onCameraChange

  // These packages type ref as an object, so observe attachment through its setter.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const bindGraphRef = useMemo<{ current: any }>(() => ({
    get current() { return graphRef.current },
    set current(graph: GraphInstance | null | undefined) {
      graphRef.current = graph ?? null
      setInstance(graph ?? null)
    },
  }), [])
  const invalidate = useCallback((layoutChanged = false) => actions.current.wake(layoutChanged), [])
  const onEngineStop = useCallback(() => actions.current.stop(), [])
  const onEngineTick = useCallback(() => actions.current.tick(), [])

  useEffect(() => {
    if (!instance) return
    const renderer = instance.renderer?.()
    if (renderer && pendingRelease.current?.renderer === renderer) {
      clearTimeout(pendingRelease.current.timer)
      pendingRelease.current = null
    }
    let engineRunning = true
    let interacting = false
    let wakeTimer: ReturnType<typeof setTimeout> | undefined
    let idleTimer: ReturnType<typeof setTimeout> | undefined

    const clearTimers = () => {
      clearTimeout(wakeTimer)
      clearTimeout(idleTimer)
      wakeTimer = idleTimer = undefined
    }
    const sleepWhenIdle = () => {
      clearTimeout(idleTimer)
      // Defer past the library's current tick: it queues its next RAF AFTER onEngineStop.
      // Control change events keep this grace period alive through inertial movement.
      idleTimer = setTimeout(() => {
        if (pauseWhenIdle && !engineRunning && !interacting && !continuousRef.current) {
          instance.pauseAnimation()
        }
      }, 100)
    }
    const wake = (layoutChanged = false) => {
      if (layoutChanged) engineRunning = true
      clearTimeout(idleTimer)
      if (document.hidden || wakeTimer !== undefined) return
      // resumeAnimation renders synchronously; defer so camera/hover handlers finish first.
      wakeTimer = setTimeout(() => {
        wakeTimer = undefined
        instance.resumeAnimation()
        cameraChangeRef.current?.(instance)
        sleepWhenIdle()
      }, 0)
    }
    const change = () => {
      cameraChangeRef.current?.(instance)
      wake()
    }
    const start = () => { interacting = true; wake() }
    const end = () => { interacting = false; wake() }
    const visibility = () => {
      if (document.hidden) {
        interacting = false
        clearTimers()
        instance.pauseAnimation()
      } else {
        wake()
      }
    }
    actions.current = {
      wake,
      stop: () => { engineRunning = false; cameraChangeRef.current?.(instance); sleepWhenIdle() },
      tick: () => { engineRunning = true; cameraChangeRef.current?.(instance) },
    }

    const canvas = instance.renderer?.().domElement
    const controls = instance.controls?.()
    controls?.addEventListener('start', start)
    controls?.addEventListener('end', end)
    controls?.addEventListener('change', change)
    canvas?.addEventListener('pointerdown', start, { passive: true })
    canvas?.addEventListener('pointermove', change, { passive: true })
    canvas?.addEventListener('pointerleave', change, { passive: true })
    canvas?.addEventListener('wheel', change, { passive: true })
    window.addEventListener('pointerup', end)
    window.addEventListener('pointercancel', end)
    window.addEventListener('blur', end)
    document.addEventListener('visibilitychange', visibility)
    visibility()

    return () => {
      clearTimers()
      actions.current = NO_ACTIONS
      controls?.removeEventListener('start', start)
      controls?.removeEventListener('end', end)
      controls?.removeEventListener('change', change)
      canvas?.removeEventListener('pointerdown', start)
      canvas?.removeEventListener('pointermove', change)
      canvas?.removeEventListener('pointerleave', change)
      canvas?.removeEventListener('wheel', change)
      window.removeEventListener('pointerup', end)
      window.removeEventListener('pointercancel', end)
      window.removeEventListener('blur', end)
      document.removeEventListener('visibilitychange', visibility)
      instance.pauseAnimation()
      if (!renderer) return
      // StrictMode's dev re-run, and a re-attached ref, hand the same kapsule back right after
      // this cleanup: release only if no run claims this renderer again before the timer fires.
      const timer = setTimeout(() => {
        if (pendingRelease.current?.timer === timer) pendingRelease.current = null
        releaseGraph(instance)
      }, 0)
      pendingRelease.current = { renderer, timer }
    }
  }, [instance, pauseWhenIdle])

  useEffect(() => { invalidate() }, [continuous, invalidate])

  return { graphRef, bindGraphRef, invalidate, onEngineStop, onEngineTick }
}
