'use client'

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { AiAttackRunState, AiFinding, AiTarget } from '@/lib/aiAttackSurface'
import { readScanStartError, scanStartNetworkError, type ScanStartError } from '@/lib/scanStartError'
import { fetchJson, formatApiError, readApiError, toApiError, type ApiError } from '@/lib/apiError'
import { LIVE_ACTIVE_POLL_MS, projectKeys, queryClass } from '@/lib/queryKeys'
import { StreamBuffer } from '@/lib/streamBuffer'

export interface AiAttackLogLine {
  log: string
  phase?: string | null
  phaseNumber?: number | null
  isPhaseStart?: boolean
  level: string
  timestamp: string
}

export interface LaunchTarget {
  baseurl: string
  path: string
  method?: string
  interface_type?: string   // custom targets carry their own shape
  model?: string
  custom?: boolean
}

export interface LaunchPayload {
  tool: string
  targets: LaunchTarget[]
  bounds: { trials?: number; asr_threshold?: number; judge_model?: string; max_turns?: number; seed?: number; parallelism?: number; timeout?: number }
  roe_confirmed: boolean
  dry_run?: boolean
  probes?: string[]
  strategies?: string[]   // promptfoo: payload-mutation strategies
  objective?: string      // pyrit: optional custom attack objective
  target_model?: string
  // Free-text app description (shared): improves giskard/promptfoo/pyrit relevance.
  target_purpose?: string
  // Target auth (shared): resolved from the UI auth mode.
  api_key?: string
  auth_header?: string
  auth_scheme?: string
}

const STOP_FAILED = 'Failed to stop AI Gauntlet scan'
const STATUS_FAILED = 'AI Gauntlet status unavailable'

/** One run's status, inside the project's scan-status family. */
export const aiGauntletRunKey = (projectId: string, runId: string) =>
  [...projectKeys.scanStatus(projectId, 'ai-gauntlet'), runId] as const

const isLive = (run: AiAttackRunState | undefined) =>
  !run || run.status === 'running' || run.status === 'starting' || run.status === 'stopping'

export function useAiAttackSurface(projectId: string | null) {
  const queryClient = useQueryClient()
  const [targets, setTargets] = useState<AiTarget[]>([])
  const [findings, setFindings] = useState<AiFinding[]>([])
  // The run the page follows; its state is the status query's, which every answer that names the
  // run (the launch, the run list, a stop) seeds and the poll keeps current.
  const [followed, setFollowed] = useState<string | null>(null)
  // AAS-1: the run's log, rendered by its own leaf (useStreamBufferView). A line is an O(1) push
  // that re-renders neither this hook's page nor the findings, once per frame at most, capped.
  const [logBuffer] = useState(() => new StreamBuffer<AiAttackLogLine>({ resetKey: projectId }))
  const [phase, setPhase] = useState<{ name: string | null; num: number | null }>({ name: null, num: null })
  const [launching, setLaunching] = useState(false)
  const [stopping, setStopping] = useState(false)
  const [loadingTargets, setLoadingTargets] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Each read keeps its own error so a failed load never reads as "none found",
  // and a failed poll keeps the last known run instead of making it look idle.
  const [targetsError, setTargetsError] = useState<string | null>(null)
  const [findingsError, setFindingsError] = useState<string | null>(null)
  // The run list's failure; the poll's own is the status query's error.
  const [listError, setListError] = useState<string | null>(null)
  const [streamError, setStreamError] = useState<string | null>(null)

  const esRef = useRef<EventSource | null>(null)
  const lastStartErrorRef = useRef<ScanStartError | null>(null)
  // Bumped when the page leaves a project (a switch, or unmount). Every read
  // checks it after its await, so a slow answer for project A never lands in
  // project B's view.
  const scopeRef = useRef(0)

  // A project switch shows the new project from scratch: nothing of A's run,
  // logs or findings, so Stop can only ever target this project's own run.
  const [shownProject, setShownProject] = useState(projectId)
  if (shownProject !== projectId) {
    setShownProject(projectId)
    setTargets([]); setFindings([]); setFollowed(null); setPhase({ name: null, num: null })
    setLaunching(false); setStopping(false); setLoadingTargets(false); setError(null)
    setTargetsError(null); setFindingsError(null); setListError(null); setStreamError(null)
  }

  // A's lines go before the new project's first paint (the reset above runs during render, where the
  // buffer cannot publish).
  useLayoutEffect(() => { logBuffer.reset(projectId) }, [logBuffer, projectId])

  // AAS-3: a Live read keyed by project and run, in place of a 3 s setInterval that ignored hidden
  // tabs and stacked calls on a slow server. React Query skips its ticks while the tab is hidden
  // and never overlaps them; it stops once the run is over, and while a stop is on its way.
  const status = useQuery<AiAttackRunState, ApiError>({
    queryKey: aiGauntletRunKey(projectId ?? '', followed ?? ''),
    queryFn: ({ signal }) => fetchJson<AiAttackRunState>(
      `/api/ai-attack-surface/${projectId}/${followed}/status`, { signal }, STATUS_FAILED),
    enabled: !!projectId && !!followed,
    ...queryClass.live,
    // A run is followed from the answer that named it, as fresh as a poll's: the first read waits
    // for the first tick instead of asking again at once.
    staleTime: LIVE_ACTIVE_POLL_MS,
    refetchInterval: (query) => (!stopping && isLive(query.state.data) ? LIVE_ACTIVE_POLL_MS : false),
  })
  const run = followed ? status.data ?? null : null
  const statusError = status.error ? toApiError(status.error, STATUS_FAILED).message : listError

  /** Follow `state`'s run from that answer on. */
  const follow = useCallback((state: AiAttackRunState) => {
    if (!projectId) return
    queryClient.setQueryData(aiGauntletRunKey(projectId, state.run_id), state)
    setFollowed(state.run_id)
  }, [projectId, queryClient])

  const stopStream = useCallback(() => {
    esRef.current?.close()
    esRef.current = null
  }, [])

  const loadTargets = useCallback(async () => {
    if (!projectId) return
    const scope = scopeRef.current
    setLoadingTargets(true)
    try {
      const r = await fetch(`/api/ai-attack-surface/${projectId}/targets`)
      if (!r.ok) throw await readApiError(r, 'Failed to load the LLM endpoints')
      const d = await r.json()
      if (scope !== scopeRef.current) return
      setTargets(d.targets || [])
      setTargetsError(null)
    } catch (e) {
      if (scope !== scopeRef.current) return
      setTargetsError(toApiError(e, 'Failed to load the LLM endpoints').message)
    } finally {
      if (scope === scopeRef.current) setLoadingTargets(false)
    }
  }, [projectId])

  const loadFindings = useCallback(async () => {
    if (!projectId) return
    const scope = scopeRef.current
    try {
      const r = await fetch(`/api/ai-attack-surface/${projectId}/findings`)
      if (!r.ok) throw await readApiError(r, 'Failed to load AI Gauntlet findings')
      const d = await r.json()
      if (scope !== scopeRef.current) return
      setFindings(d.findings || [])
      setFindingsError(null)
    } catch (e) {
      if (scope !== scopeRef.current) return
      setFindingsError(toApiError(e, 'Failed to load AI Gauntlet findings').message)
    }
  }, [projectId])

  // A finished run closes its stream and reads its findings, whichever answer said so.
  const finishedRun = run && (run.status === 'completed' || run.status === 'error') ? run.run_id : null
  useEffect(() => {
    if (!finishedRun) return
    stopStream()
    void loadFindings()
  }, [finishedRun, stopStream, loadFindings])

  // Open the SSE log stream for a run. Reusable by launch AND by reconnect-on-mount (so a page
  // refresh re-attaches to an in-flight scan); the followed run's status query polls beside it.
  const attachStream = useCallback((runId: string) => {
    if (!projectId) return
    stopStream()
    const es = new EventSource(`/api/ai-attack-surface/${projectId}/${runId}/logs`)
    esRef.current = es
    setStreamError(null)
    // The server replays the full log history on (re)connect; reset our view on
    // open so a refresh/reconnect restores everything without duplicating lines.
    es.onopen = () => { logBuffer.clear(); setPhase({ name: null, num: null }); setStreamError(null) }
    es.addEventListener('log', (ev: MessageEvent) => {
      try {
        const data = JSON.parse(ev.data) as AiAttackLogLine
        logBuffer.push(data)
        if (data.isPhaseStart && data.phase) {
          setPhase({ name: data.phase, num: data.phaseNumber ?? null })
        }
      } catch {
        /* ignore malformed line */
      }
    })
    // A named `error` event is the orchestrator giving up on the stream. Its text
    // is a raw exception, so it goes to the console, not the screen.
    es.addEventListener('error', (ev: Event) => {
      const data = (ev as MessageEvent).data
      if (typeof data !== 'string' || !data) return
      console.error('AI Gauntlet log stream error:', data)
      setStreamError('Log stream lost: the orchestrator stopped streaming this run\'s logs')
    })
    es.addEventListener('complete', () => es.close())
    // EventSource also lands here when the stream simply ended with the run: poll
    // at once so a finished run reads as finished, and the page shows the loss
    // only while the run is still live.
    es.onerror = () => {
      es.close()
      // A closed source must not read as attached, or reconnect() never re-attaches.
      if (esRef.current === es) esRef.current = null
      setStreamError((prev) => prev ?? 'Log stream lost')
      void queryClient.refetchQueries({ queryKey: aiGauntletRunKey(projectId, runId), exact: true })
    }
  }, [projectId, stopStream, queryClient, logBuffer])

  // On mount / project change, re-attach to any still-running scan so the page
  // is stateful across reloads (status + phase + live logs all restored).
  const reconnect = useCallback(async () => {
    if (!projectId || esRef.current) return
    const scope = scopeRef.current
    try {
      const r = await fetch(`/api/ai-attack-surface/${projectId}/all`)
      // An orchestrator that cannot list its runs is not "no run in flight".
      if (!r.ok) throw await readApiError(r, 'AI Gauntlet status unavailable')
      const d = await r.json()
      if (scope !== scopeRef.current) return
      setListError(null)
      const active = (d.runs || []).find(
        (x: AiAttackRunState) => x.status === 'running' || x.status === 'starting')
      // Re-check after the await: a launch during the fetch may have attached a
      // stream already (avoid a double-attach race).
      if (active && !esRef.current) {
        follow(active)
        attachStream(active.run_id)
      }
    } catch (e) {
      if (scope !== scopeRef.current) return
      setListError(toApiError(e, STATUS_FAILED).message)
    }
  }, [projectId, attachStream, follow])

  const launch = useCallback(async (payload: LaunchPayload): Promise<AiAttackRunState | null> => {
    if (!projectId) return null
    setLaunching(true)
    setStopping(false)
    setError(null)
    logBuffer.clear()
    setFindings([])
    setPhase({ name: null, num: null })
    stopStream()
    lastStartErrorRef.current = null
    const scope = scopeRef.current
    try {
      let r: Response
      try {
        r = await fetch(`/api/ai-attack-surface/${projectId}/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        })
      } catch (e) {
        lastStartErrorRef.current = scanStartNetworkError(e, 'Failed to launch')
        throw e
      }
      if (!r.ok) {
        lastStartErrorRef.current = await readScanStartError(r, 'Failed to launch')
        throw new Error(lastStartErrorRef.current.message)
      }
      const d = await r.json()
      // Launched for a project the page has left: its page re-attaches on return.
      if (scope !== scopeRef.current) return d
      follow(d)
      setListError(null)
      attachStream(d.run_id)
      return d
    } catch (e) {
      if (scope !== scopeRef.current) return null
      if (!lastStartErrorRef.current) lastStartErrorRef.current = scanStartNetworkError(e, 'Launch failed')
      const failed = lastStartErrorRef.current
      setError(formatApiError({
        reason: failed.message, code: failed.code, status: failed.status ?? 0, upstreamStatus: failed.upstreamStatus,
      }))
      return null
    } finally {
      if (scope === scopeRef.current) setLaunching(false)
    }
  }, [projectId, attachStream, stopStream, follow, logBuffer])

  const getLastStartError = useCallback(() => lastStartErrorRef.current, [])

  const stop = useCallback(async () => {
    if (!projectId || !run?.run_id) return
    // React immediately: flag stopping + freeze the log stream so the operator
    // sees instant feedback instead of waiting on the backend kill.
    setStopping(true)
    stopStream()
    setError(null)
    const scope = scopeRef.current
    const key = aiGauntletRunKey(projectId, run.run_id)
    // A poll answer still on its way predates the stop: it must not land after the stop's.
    void queryClient.cancelQueries({ queryKey: key, exact: true })
    try {
      const r = await fetch(`/api/ai-attack-surface/${projectId}/${run.run_id}/stop`, { method: 'POST' })
      if (!r.ok) throw await readApiError(r, STOP_FAILED)
      const d = await r.json().catch(() => null) as AiAttackRunState | null
      if (scope !== scopeRef.current) return
      // The stop's answer is the run's state: the authoritative stopped one, or idle.
      queryClient.setQueryData<AiAttackRunState>(key, (prev) =>
        d && d.status ? d : prev && { ...prev, status: 'idle' })
    } catch (e) {
      if (scope !== scopeRef.current) return
      // The run is still live as far as anyone knows: keep it, say why the stop
      // failed, and resume the stream + poll the stop froze.
      const failed = toApiError(e, STOP_FAILED)
      setError(failed.reason === STOP_FAILED ? failed.message : `Stop failed: ${failed.message}`)
      attachStream(run.run_id)
    } finally {
      if (scope === scopeRef.current) setStopping(false)
    }
    if (scope === scopeRef.current) loadFindings()
  }, [projectId, run, stopStream, loadFindings, attachStream, queryClient])

  // Leaving a project (a switch, or unmount) detaches its stream: it was bound to it, and
  // reconnect() for the next project bails out while a stream is still attached. The status
  // poll is keyed by project, so the switch's reset of the followed run ends it.
  const leaveProject = useCallback(() => {
    scopeRef.current++
    lastStartErrorRef.current = null
    stopStream()
  }, [stopStream])
  useEffect(() => leaveProject, [projectId, leaveProject])

  // Re-attach to an in-flight scan on mount / project change (statefulness).
  useEffect(() => { reconnect() }, [reconnect])

  return {
    targets, findings, run, logBuffer, phase, launching, stopping, loadingTargets, error,
    targetsError, findingsError, statusError, streamError,
    loadTargets, loadFindings, launch, stop, reconnect, getLastStartError,
  }
}
