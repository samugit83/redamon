'use client'

import { useEffect, useLayoutEffect, useRef } from 'react'

// The same "seen live" states as scanFailureToast (components/scans/scanErrors.ts).
const ACTIVE = new Set(['starting', 'running', 'paused', 'pausing', 'stopping'])
const ENDED = new Set(['completed', 'error'])

/** A scan's status, and what tells its run from the next one: its start time. */
export interface LiveScan {
  status: string
  run: string | null
}

/**
 * True when `scan` is an end this page has not counted: the scan was seen running here, or the run
 * that ended is not the one last seen (one started elsewhere and ended between two polls).
 */
export function endedLive(previous: LiveScan | undefined, scan: LiveScan): boolean {
  if (!previous || !ENDED.has(scan.status)) return false
  return ACTIVE.has(previous.status) || previous.run !== scan.run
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

/** `state` as useLiveCompletion reads it; undefined while unknown or another project's. */
export function liveScan(
  state: { project_id?: string | null; status?: string | null; started_at?: string | null } | null | undefined,
  projectId: string | null,
): LiveScan | undefined {
  const status = statusOf(state, projectId)
  return status === undefined ? undefined : { status, run: state?.started_at ?? null }
}

/**
 * Calls `onEnded` with the keys whose scan ended while this page watched it.
 *
 * The orchestrator keeps a finished scan's state until it is stopped, so a
 * status read at mount is often already `completed`: reacting to that refetched
 * the whole graph, bypassing every cache, on every /graph visit. The first
 * state known of a key is only remembered. After it, an end counts when the
 * scan was seen active, or when the run that ended is another than the one
 * remembered: with the 30 s idle poll, a scan started from another tab, MCP or
 * the scheduler can start and end between two reads and never be seen running.
 *
 * `scans` maps a key to its state, undefined while unknown: a scanner's own key
 * (`recon`), or `kind:id` for one of a kind's several runs. A run key that
 * appears after the page's first read is a run started since, so it counts
 * when it is already ended. (A run list that could not be read at first, then
 * lists old runs, refreshes once.) Everything seen is forgotten when `scope`
 * (the project) changes. A cleanup `onEnded` returns runs on the next scope
 * change or on unmount.
 */
export function useLiveCompletion(
  scope: string | null,
  scans: Record<string, LiveScan | undefined>,
  onEnded: (keys: string[]) => (() => void) | void,
) {
  const onEndedRef = useRef(onEnded)
  useLayoutEffect(() => { onEndedRef.current = onEnded })

  const cleanupsRef = useRef<Array<() => void>>([])
  useEffect(() => () => {
    for (const cleanup of cleanupsRef.current) cleanup()
    cleanupsRef.current = []
  }, [scope])

  // `read`: the page has read the project's statuses once, so a run key new after it is a new run.
  const seenRef = useRef<{ scope: string | null; read: boolean; scans: Map<string, LiveScan> }>({
    scope, read: false, scans: new Map(),
  })
  // A new object each render; its content is what decides whether to look again.
  const signature = JSON.stringify(scans)
  useEffect(() => {
    if (seenRef.current.scope !== scope) seenRef.current = { scope, read: false, scans: new Map() }
    const memory = seenRef.current
    const ended: string[] = []
    let known = false
    for (const [key, scan] of Object.entries(JSON.parse(signature) as Record<string, LiveScan | undefined>)) {
      if (!scan) continue
      known = true
      const previous = memory.scans.get(key)
      const newRun = !previous && memory.read && key.includes(':')
      if (previous ? endedLive(previous, scan) : newRun && ENDED.has(scan.status)) ended.push(key)
      memory.scans.set(key, scan)
    }
    if (known) memory.read = true
    if (ended.length === 0) return
    const cleanup = onEndedRef.current(ended)
    if (cleanup) cleanupsRef.current.push(cleanup)
  }, [scope, signature])
}
