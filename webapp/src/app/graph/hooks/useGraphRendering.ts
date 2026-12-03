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

/** A pulse the hook drives on its own timer, so the library's frame loop can sleep. */
export interface GlowAnimation {
  /** Pose every pulsing ring for this time, in seconds. */
  frame: (timeSeconds: number) => void
  /** Put every ring back in the pose it was built with. */
  rest: () => void
}

export const GLOW_FPS = 12
/** With no interaction and no data change for this long, the pulse stops at rest. */
export const GLOW_IDLE_MS = 30_000
const GLOW_FRAME_MS = Math.round(1000 / GLOW_FPS)
const IDLE_GRACE_MS = 100

interface RenderActions {
  wake: (layoutChanged?: boolean) => void
  stop: () => void
  tick: () => void
  keepAwake: (ms: number) => void
  syncShown: () => void
}

const NO_ACTIONS: RenderActions = { wake: () => {}, stop: () => {}, tick: () => {}, keepAwake: () => {}, syncShown: () => {} }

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

/**
 * Keep the library's own interaction/simulation loop, and let 3D scenes sleep once it settles.
 *
 * The library loop renders every frame and hit-tests the scene for hover, so it runs only while
 * the layout moves, the user interacts, or a `keepAwake` burst lasts. A `glow` pulses on a
 * GLOW_FPS timer instead, drawing one composer frame per step while the loop sleeps, and stops
 * GLOW_IDLE_MS after the last interaction or data change (never under reduced motion).
 *
 * `active` false is a canvas kept mounted but not shown: it is paused like a hidden tab, and keeps
 * its renderer, scene and camera for when it is shown again.
 */
export function useGraphRendering(
  pauseWhenIdle: boolean,
  onCameraChange?: (graph: GraphInstance) => void,
  glow?: GlowAnimation | null,
  active = true,
) {
  // The two graph packages expose different imperative APIs.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const graphRef = useRef<any>(null)
  const [instance, setInstance] = useState<GraphInstance | null>(null)
  const glowRef = useRef(glow)
  const cameraChangeRef = useRef(onCameraChange)
  const activeRef = useRef(active)
  const actions = useRef<RenderActions>(NO_ACTIONS)
  const pendingRelease = useRef<{ renderer: unknown; timer: ReturnType<typeof setTimeout> } | null>(null)
  glowRef.current = glow
  cameraChangeRef.current = onCameraChange
  activeRef.current = active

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
  /** Keep the library loop running for `ms` (particles move only inside it). */
  const keepAwake = useCallback((ms: number) => actions.current.keepAwake(ms), [])

  useEffect(() => {
    if (!instance) return
    const renderer = instance.renderer?.()
    if (renderer && pendingRelease.current?.renderer === renderer) {
      clearTimeout(pendingRelease.current.timer)
      pendingRelease.current = null
    }
    const reducedMotion = typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : undefined
    let engineRunning = true
    let interacting = false
    let looping = false
    let awakeUntil = 0
    let glowUntil = 0
    let wakeTimer: ReturnType<typeof setTimeout> | undefined
    let idleTimer: ReturnType<typeof setTimeout> | undefined
    let glowTimer: ReturnType<typeof setTimeout> | undefined
    const unseen = () => document.hidden || !activeRef.current

    const clearTimers = () => {
      clearTimeout(wakeTimer)
      clearTimeout(idleTimer)
      clearTimeout(glowTimer)
      wakeTimer = idleTimer = glowTimer = undefined
    }
    const pause = () => {
      looping = false
      instance.pauseAnimation()
    }
    // While the library loop runs it draws the pulse itself; a second draw would double the cost.
    const drawGlow = () => {
      if (!looping) instance.postProcessingComposer?.()?.render()
    }
    const glowStep = () => {
      glowTimer = undefined
      const animation = glowRef.current
      if (!animation || unseen()) return
      if (reducedMotion?.matches || Date.now() >= glowUntil) {
        animation.rest()
        drawGlow()
        return
      }
      animation.frame(Date.now() / 1000)
      drawGlow()
      glowTimer = setTimeout(glowStep, GLOW_FRAME_MS)
    }
    const extendGlow = () => {
      if (!glowRef.current || reducedMotion?.matches) return
      glowUntil = Date.now() + GLOW_IDLE_MS
      if (glowTimer === undefined) glowTimer = setTimeout(glowStep, GLOW_FRAME_MS)
    }
    const sleepWhenIdle = (delay = IDLE_GRACE_MS) => {
      clearTimeout(idleTimer)
      // Defer past the library's current tick: it queues its next RAF AFTER onEngineStop.
      // Control change events keep this grace period alive through inertial movement.
      idleTimer = setTimeout(() => {
        idleTimer = undefined
        const burstLeft = awakeUntil - Date.now()
        if (burstLeft > 0) sleepWhenIdle(burstLeft)
        else if (pauseWhenIdle && !engineRunning && !interacting) pause()
      }, delay)
    }
    const wake = (layoutChanged = false) => {
      if (layoutChanged) engineRunning = true
      clearTimeout(idleTimer)
      if (unseen()) return
      extendGlow()
      if (wakeTimer !== undefined) return
      // resumeAnimation renders synchronously; defer so camera/hover handlers finish first.
      wakeTimer = setTimeout(() => {
        wakeTimer = undefined
        looping = true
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
      if (unseen()) {
        interacting = false
        clearTimers()
        pause()
      } else {
        wake()
      }
    }
    actions.current = {
      wake,
      stop: () => { engineRunning = false; cameraChangeRef.current?.(instance); sleepWhenIdle() },
      tick: () => { engineRunning = true; cameraChangeRef.current?.(instance) },
      keepAwake: (ms) => { awakeUntil = Math.max(awakeUntil, Date.now() + ms); wake() },
      syncShown: visibility,
    }

    const canvas = renderer?.domElement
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
      pause()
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

  const hasGlow = !!glow
  useEffect(() => { invalidate() }, [hasGlow, invalidate])
  useEffect(() => { actions.current.syncShown() }, [active])

  return { graphRef, bindGraphRef, invalidate, onEngineStop, onEngineTick, keepAwake }
}
