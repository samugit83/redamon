/**
 * Test support for anything that renders through lib/streamBuffer.ts: animation frames run only
 * when a test says so, so "one render per frame" is observable.
 *
 *   const frames = installManualFrames()   // at the top of a describe or file: stubs rAF per test
 *   ...push events...
 *   frames.run()                       // runs the frame inside act()
 */
import { act } from '@testing-library/react'
import { afterEach, beforeEach, vi } from 'vitest'

export interface ManualFrames {
  /** Runs every callback queued for the next frame, inside act(). */
  run: () => void
  /** Callbacks waiting for the next frame. */
  readonly pending: number
}

export function installManualFrames(): ManualFrames {
  let queued = new Map<number, FrameRequestCallback>()
  let nextId = 0

  beforeEach(() => {
    queued = new Map()
    nextId = 0
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      const id = ++nextId
      queued.set(id, cb)
      return id
    })
    vi.stubGlobal('cancelAnimationFrame', (id: number) => { queued.delete(id) })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  return {
    run() {
      const callbacks = [...queued.values()]
      queued = new Map()
      act(() => { for (const cb of callbacks) cb(performance.now()) })
    },
    get pending() {
      return queued.size
    },
  }
}
