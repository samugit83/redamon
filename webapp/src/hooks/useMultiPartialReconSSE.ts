'use client'

import { useState, useEffect, useCallback, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { ReconLogEvent } from '@/lib/recon-types'
import { StreamBuffer } from '@/lib/streamBuffer'
import { STREAM_EVENT_ERROR, describeStreamFailure, reconnectingText } from './useReconSSE'
import { LOG_STREAM_LOST } from './logStreamError'
import { applyScanEnd } from './useScanStatus'

interface UseMultiPartialReconSSEOptions {
  projectId: string | null
  /** The run_id of the currently visible logs drawer (only this run gets an SSE connection) */
  activeRunId: string | null
  /** Fires on every incoming log event (even when this run is not the drawer-active one). */
  onLog?: (runId: string, event: ReconLogEvent) => void
  /** Fires when a run emits a terminal 'complete' event. */
  onComplete?: (runId: string) => void
}

/** A run's lines older than its logsMap entry: the buffer's earlier store, and how many are gone for good. */
export interface RunEarlierLines {
  count: number
  dropped: number
  /** Up to `n` lines just before the run's logsMap entry, oldest first. */
  load: (n: number) => ReconLogEvent[]
}

interface UseMultiPartialReconSSEReturn {
  /**
   * Logs keyed by run_id, persisted across drawer switches: the newest 5,000 lines of each run
   * (lib/streamBuffer.ts), a new array at most once per animation frame. Read-only.
   */
  logsMap: Record<string, ReconLogEvent[]>
  earlierMap: Record<string, RunEarlierLines>
  /** Phase info for each run */
  phaseMap: Record<string, { phase: string | null; phaseNumber: number | null }>
  isConnected: boolean
  error: string | null
  clearLogsForRun: (runId: string) => void
}

export function useMultiPartialReconSSE({
  projectId,
  activeRunId,
  onLog,
  onComplete,
}: UseMultiPartialReconSSEOptions): UseMultiPartialReconSSEReturn {
  const queryClient = useQueryClient()
  const [logsMap, setLogsMap] = useState<Record<string, ReconLogEvent[]>>({})
  const [earlierMap, setEarlierMap] = useState<Record<string, RunEarlierLines>>({})
  const [phaseMap, setPhaseMap] = useState<Record<string, { phase: string | null; phaseNumber: number | null }>>({})
  const [isConnected, setIsConnected] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const eventSourceRef = useRef<EventSource | null>(null)
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null)
  const reconnectAttempts = useRef(0)
  const activeRunIdRef = useRef(activeRunId)
  const onLogRef = useRef(onLog)
  const onCompleteRef = useRef(onComplete)
  const seenKeysByRun = useRef<Record<string, Set<string>>>({})
  // One buffer per run: a line is an O(1) push, and logsMap takes the run's new lines once per frame
  // instead of copying the whole log, and re-rendering the page, per line.
  const runBuffers = useRef(new Map<string, { buffer: StreamBuffer<ReconLogEvent>; unsubscribe: () => void }>())
  const maxReconnectAttempts = 5

  // Keep ref in sync
  useEffect(() => {
    activeRunIdRef.current = activeRunId
  }, [activeRunId])

  useEffect(() => {
    onLogRef.current = onLog
    onCompleteRef.current = onComplete
  }, [onLog, onComplete])

  const bufferFor = useCallback((runId: string) => {
    const known = runBuffers.current.get(runId)
    if (known) return known.buffer
    const buffer = new StreamBuffer<ReconLogEvent>()
    const unsubscribe = buffer.subscribe(() => {
      const snapshot = buffer.getSnapshot()
      const items = snapshot.items as ReconLogEvent[]
      setLogsMap(prev => (prev[runId] === items ? prev : { ...prev, [runId]: items }))
      const earlier: RunEarlierLines = {
        count: snapshot.earlierCount,
        dropped: snapshot.droppedCount,
        load: (n: number) => buffer.readEarlier(snapshot, n),
      }
      setEarlierMap(prev => ({ ...prev, [runId]: earlier }))
    })
    runBuffers.current.set(runId, { buffer, unsubscribe })
    return buffer
  }, [])

  const clearLogsForRun = useCallback((runId: string) => {
    runBuffers.current.get(runId)?.unsubscribe()
    runBuffers.current.delete(runId)
    setLogsMap(prev => {
      const next = { ...prev }
      delete next[runId]
      return next
    })
    setEarlierMap(prev => {
      const next = { ...prev }
      delete next[runId]
      return next
    })
    setPhaseMap(prev => {
      const next = { ...prev }
      delete next[runId]
      return next
    })
    delete seenKeysByRun.current[runId]
  }, [])

  // Connect/disconnect SSE based on activeRunId
  useEffect(() => {
    // Cleanup previous connection
    if (eventSourceRef.current) {
      eventSourceRef.current.close()
      eventSourceRef.current = null
      // eslint-disable-next-line react-hooks/set-state-in-effect -- SSE subscription: switching runs closes the old stream and marks it disconnected
      setIsConnected(false)
    }
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }
    reconnectAttempts.current = 0

    if (!projectId || !activeRunId) return

    const runId = activeRunId

    function connect() {
      if (!projectId || !runId) return

      const url = `/api/recon/${projectId}/partial/${runId}/logs`
      const eventSource = new EventSource(url)
      eventSourceRef.current = eventSource

      eventSource.onopen = () => {
        setIsConnected(true)
        setError(null)
        reconnectAttempts.current = 0
      }

      // Safety net dedup: backend resumes via Docker `since=` on reconnect, but
      // that's second-granular, so a replay boundary line may still slip through.
      // Keep a bounded Set of recently-seen (timestamp|log) keys per run.
      const seenKeysRef = seenKeysByRun.current[runId] ?? new Set<string>()
      seenKeysByRun.current[runId] = seenKeysRef

      eventSource.addEventListener('log', (event) => {
        try {
          const eventData = (event as MessageEvent).data
          if (!eventData) return

          const data = JSON.parse(eventData)
          const logEvent: ReconLogEvent = {
            log: data.log,
            timestamp: data.timestamp,
            phase: data.phase,
            phaseNumber: data.phaseNumber,
            isPhaseStart: data.isPhaseStart,
            level: data.level || 'info',
          }

          const dedupKey = `${logEvent.timestamp}|${logEvent.log}`
          if (seenKeysRef.has(dedupKey)) {
            return
          }
          seenKeysRef.add(dedupKey)
          // Bound memory: keep only the most recent ~1000 keys
          if (seenKeysRef.size > 1000) {
            const first = seenKeysRef.values().next().value
            if (first !== undefined) seenKeysRef.delete(first)
          }

          // Always notify upstream (used to drive graph refetches). Independent
          // of whether this run's drawer is open.
          onLogRef.current?.(runId, logEvent)

          // Only append if this is still the active run
          if (activeRunIdRef.current === runId) {
            bufferFor(runId).push(logEvent)

            if (logEvent.isPhaseStart && logEvent.phase && logEvent.phaseNumber) {
              setPhaseMap(prev => ({
                ...prev,
                [runId]: { phase: logEvent.phase!, phaseNumber: logEvent.phaseNumber! },
              }))
            }
          }
        } catch (err) {
          console.error('Error parsing partial recon SSE log event:', err)
        }
      })

      eventSource.addEventListener('error', (event) => {
        try {
          const eventData = (event as MessageEvent).data
          if (!eventData) return

          const data = JSON.parse(eventData)
          if (data.error) {
            console.error('Partial recon log stream error event:', data.error)
            setError(STREAM_EVENT_ERROR)
          }
        } catch {
          // Connection-level error, not a named error event
        }
      })

      eventSource.addEventListener('complete', (event) => {
        try {
          const eventData = (event as MessageEvent).data
          if (!eventData) return

          onCompleteRef.current?.(runId)
          eventSource.close()
          setIsConnected(false)
          // The run's status shows the end now; the next poll only confirms it.
          applyScanEnd(queryClient, projectId, 'partialRecon', JSON.parse(eventData), runId)
        } catch (err) {
          console.error('Error parsing partial recon SSE complete event:', err)
        }
      })

      eventSource.onerror = () => {
        setIsConnected(false)
        eventSource.close()

        if (reconnectAttempts.current < maxReconnectAttempts && activeRunIdRef.current === runId) {
          const delay = Math.min(1000 * Math.pow(2, reconnectAttempts.current), 10000)
          reconnectAttempts.current++
          setError(reconnectingText(reconnectAttempts.current, maxReconnectAttempts))
          reconnectTimeoutRef.current = setTimeout(connect, delay)
        } else if (reconnectAttempts.current >= maxReconnectAttempts) {
          setError(LOG_STREAM_LOST)
          void describeStreamFailure(url).then(message => {
            if (eventSourceRef.current === eventSource) setError(message)
          })
        }
      }
    }

    connect()

    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close()
        eventSourceRef.current = null
      }
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current)
        reconnectTimeoutRef.current = null
      }
      setIsConnected(false)
    }
  }, [projectId, activeRunId, queryClient, bufferFor])

  useEffect(() => {
    const buffers = runBuffers.current
    return () => {
      for (const { unsubscribe } of buffers.values()) unsubscribe()
      buffers.clear()
    }
  }, [])

  return {
    logsMap,
    earlierMap,
    phaseMap,
    isConnected,
    error,
    clearLogsForRun,
  }
}

export default useMultiPartialReconSSE
