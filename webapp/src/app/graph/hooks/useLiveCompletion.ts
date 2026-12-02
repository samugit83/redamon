'use client'

import { useEffect, useLayoutEffect, useRef } from 'react'

// The same "seen live" states as scanFailureToast (components/scans/scanErrors.ts).
const ACTIVE = new Set(['starting', 'running', 'paused', 'pausing', 'stopping'])
const ENDED = new Set(['completed', 'error'])

/** True when a scan this page saw running has just finished or failed. */
export function endedLive(previous: string | undefined, status: string): boolean {
  return previous !== undefined && ACTIVE.has(previous) && ENDED.has(status)
}

/**
 * A scan state's status, or undefined when the state belongs to another
 * project: the status hooks keep the previous project's state until the new
 * project's first poll answers, and that state must not read as this project's.
 */
export function statusOf(
  state: { project_id?: string | null; status?: string | null } | null | undefined,
  projectId: string | null,
): string | undefined {
  if (!state?.status) return undefined
  if (state.project_id && state.project_id !== projectId) return undefined
  return state.status
}

/**
 * Calls `onEnded` with the keys whose scan ended while this page watched it.
 *
 * The orchestrator keeps a finished scan's state until it is stopped, so a
 * status read at mount is often already `completed`: reacting to that refetched
 * the whole graph, bypassing every cache, on every /graph visit. Only a change
 * from an active state counts. `statuses` maps a key (one per scan, or per
 * run) to its status, undefined while unknown; everything seen is forgotten
 * when `scope` (the project) changes. A cleanup `onEnded` returns runs on the
 * next scope change or on unmount.
 */
export function useLiveCompletion(
  scope: string | null,
  statuses: Record<string, string | undefined>,
  onEnded: (keys: string[]) => (() => void) | void,
) {
  const onEndedRef = useRef(onEnded)
  useLayoutEffect(() => { onEndedRef.current = onEnded })

  const cleanupsRef = useRef<Array<() => void>>([])
  useEffect(() => () => {
    for (const cleanup of cleanupsRef.current) cleanup()
    cleanupsRef.current = []
  }, [scope])

  const seenRef = useRef<{ scope: string | null; statuses: Map<string, string> }>({ scope, statuses: new Map() })
  // A new object each render; its content is what decides whether to look again.
  const signature = JSON.stringify(statuses)
  useEffect(() => {
    if (seenRef.current.scope !== scope) seenRef.current = { scope, statuses: new Map() }
    const seen = seenRef.current.statuses
    const ended: string[] = []
    for (const [key, status] of Object.entries(JSON.parse(signature) as Record<string, string | undefined>)) {
      if (!status) continue
      if (endedLive(seen.get(key), status)) ended.push(key)
      seen.set(key, status)
    }
    if (ended.length === 0) return
    const cleanup = onEndedRef.current(ended)
    if (cleanup) cleanupsRef.current.push(cleanup)
  }, [scope, signature])
}
