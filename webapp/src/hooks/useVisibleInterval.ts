'use client'

import { useEffect, useLayoutEffect, useRef } from 'react'

/**
 * `tick` every `ms` while `enabled` and the tab is shown. A hidden tab ticks nothing (a poll there
 * only loads the server for a page nobody looks at); shown again, it ticks at once, so what changed
 * meanwhile shows without waiting a period, then every `ms` again. The latest `tick` is called, so a
 * new closure does not restart the period.
 */
export function useVisibleInterval(tick: () => void, ms: number, enabled: boolean): void {
  const tickRef = useRef(tick)
  useLayoutEffect(() => { tickRef.current = tick })
  useEffect(() => {
    if (!enabled) return
    let handle: ReturnType<typeof setInterval> | null = null
    const start = () => { handle ??= setInterval(() => tickRef.current(), ms) }
    const stop = () => {
      if (handle !== null) clearInterval(handle)
      handle = null
    }
    const onVisibility = () => {
      if (document.visibilityState === 'hidden') {
        stop()
      } else if (handle === null) {
        tickRef.current()
        start()
      }
    }
    if (document.visibilityState !== 'hidden') start()
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [enabled, ms])
}
