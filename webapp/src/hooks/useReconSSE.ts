'use client'

import { useState, useEffect, useCallback, useLayoutEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { ReconLogEvent } from '@/lib/recon-types'
import { StreamBuffer } from '@/lib/streamBuffer'
import { applyScanEnd } from './useScanStatus'
import { LOG_STREAM_EVENT_ERROR, LOG_STREAM_LOST, describeLogStreamLoss } from './logStreamError'

export const STREAM_EVENT_ERROR = LOG_STREAM_EVENT_ERROR

export function describeStreamFailure(url: string): Promise<string> {
  return describeLogStreamLoss(url, LOG_STREAM_LOST)
}

const RECONNECTING = 'Log stream disconnected; reconnecting'

/** Shown while a dropped stream is retried, so the drawer does not look live. */
export function reconnectingText(attempt: number, max: number): string {
  return `${RECONNECTING} (attempt ${attempt} of ${max})`
}

/** True for the retry notice: a caller that toasts errors skips it. */
export function isStreamReconnecting(error: string | null | undefined): boolean {
  return !!error && error.startsWith(RECONNECTING)
}

interface UseReconSSEOptions {
  projectId: string | null
  enabled: boolean
  onLog?: (event: ReconLogEvent) => void
  onPhaseChange?: (phase: string, phaseNumber: number) => void
  onComplete?: (status: string, error?: string) => void
  onError?: (error: string) => void
}

interface UseReconSSEReturn {
  /**
   * The run's lines, capped (lib/streamBuffer.ts). Pushing never renders the component that holds
   * the stream: the drawer renders them through useStreamBufferView, and only while it is open.
   */
  logBuffer: StreamBuffer<ReconLogEvent>
  isConnected: boolean
  error: string | null
  clearLogs: () => void
  currentPhase: string | null
  currentPhaseNumber: number | null
  /** Domain batch outer progress; null for every other kind of run. */
  currentGroup: string | null
  groupNumber: number | null
  totalGroups: number | null
}

export function useReconSSE({
  projectId,
  enabled,
  onLog,
  onPhaseChange,
  onComplete,
  onError,
}: UseReconSSEOptions): UseReconSSEReturn {
  const queryClient = useQueryClient()
  const [logBuffer] = useState(() => new StreamBuffer<ReconLogEvent>({ resetKey: projectId }))
  // Another project's lines are released in the commit that switches, before the old stream is
  // closed in the passive cleanup; a line it still delivers meanwhile is not this project's.
  const projectRef = useRef(projectId)
  useLayoutEffect(() => {
    projectRef.current = projectId
    logBuffer.reset(projectId)
  }, [logBuffer, projectId])
  const [isConnected, setIsConnected] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [currentPhase, setCurrentPhase] = useState<string | null>(null)
  const [currentPhaseNumber, setCurrentPhaseNumber] = useState<number | null>(null)
  // Domain batch: the OUTER progress. Phases restart at 1 for every group, so
  // without this the drawer cannot tell group 2 starting from group 1 looping.
  const [currentGroup, setCurrentGroup] = useState<string | null>(null)
  const [groupNumber, setGroupNumber] = useState<number | null>(null)
  const [totalGroups, setTotalGroups] = useState<number | null>(null)

  const eventSourceRef = useRef<EventSource | null>(null)
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null)
  const reconnectAttempts = useRef(0)
  const maxReconnectAttempts = 5
  // The orchestrator replays the whole run log on every connection, so the
  // first line of a (re)connection starts the list over instead of appending a
  // second copy. Cleared on that line rather than at connect, so the drawer is
  // not blank while the replay is on its way, or if it never comes.
  const replayPendingRef = useRef(false)

  // Read through a ref: the page hands a new callback whenever its graph
  // refetch changes, and reconnecting for that replayed the whole log again.
  const callbacksRef = useRef({ onLog, onPhaseChange, onComplete, onError })
  useLayoutEffect(() => { callbacksRef.current = { onLog, onPhaseChange, onComplete, onError } })

  const clearLogs = useCallback(() => {
    logBuffer.clear()
    setCurrentPhase(null)
    setCurrentPhaseNumber(null)
    setCurrentGroup(null)
    setGroupNumber(null)
    setTotalGroups(null)
  }, [logBuffer])

  const connect = useCallback(() => {
    const pushLog = (logEvent: ReconLogEvent) => {
      if (projectRef.current !== projectId) return
      if (replayPendingRef.current) {
        replayPendingRef.current = false
        // Cleared and refilled in one frame: the drawer goes from the old lines to the replayed ones.
        logBuffer.clear()
      }
      logBuffer.push(logEvent)
      callbacksRef.current.onLog?.(logEvent)
    }

    // Named, so a retry reopens the stream with the props this callback was made with.
    function open() {
      if (!projectId || !enabled) return

      // Clean up existing connection
      if (eventSourceRef.current) {
        eventSourceRef.current.close()
      }

      const url = `/api/recon/${projectId}/logs`
      const eventSource = new EventSource(url)
      eventSourceRef.current = eventSource
      replayPendingRef.current = true

      eventSource.onopen = () => {
        setIsConnected(true)
        setError(null)
        reconnectAttempts.current = 0
      }

      // Handle named 'log' events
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

          pushLog(logEvent)

          // Update phase tracking
          if (logEvent.isPhaseStart && logEvent.phase && logEvent.phaseNumber) {
            setCurrentPhase(logEvent.phase)
            setCurrentPhaseNumber(logEvent.phaseNumber)
            callbacksRef.current.onPhaseChange?.(logEvent.phase, logEvent.phaseNumber)
          }

          // Domain batch: a new group resets the phase counter, so track it too.
          if (data.isGroupStart && data.groupNumber) {
            setCurrentGroup(data.currentGroup ?? null)
            setGroupNumber(data.groupNumber)
            setTotalGroups(data.totalGroups ?? null)
          }
        } catch (err) {
          console.error('Error parsing SSE log event:', err)
        }
      })

      // Handle named 'error' events (from server, not connection errors)
      eventSource.addEventListener('error', (event) => {
        try {
          const eventData = (event as MessageEvent).data
          // Connection errors don't have data - ignore them (handled by onerror)
          if (!eventData) return

          const data = JSON.parse(eventData)
          if (data.error) {
            console.error('Recon log stream error event:', data.error)
            setError(STREAM_EVENT_ERROR)
            callbacksRef.current.onError?.(STREAM_EVENT_ERROR)
          }
        } catch (err) {
          console.error('Error parsing SSE error event:', err)
        }
      })

      // Handle named 'complete' events
      eventSource.addEventListener('complete', (event) => {
        try {
          const eventData = (event as MessageEvent).data
          if (!eventData) return

          const data = JSON.parse(eventData)
          // The scan status shows the end now; the next poll only confirms it.
          applyScanEnd(queryClient, projectId, 'recon', data)
          callbacksRef.current.onComplete?.(data.status, data.error)
          // Close connection after completion
          eventSource.close()
          setIsConnected(false)
        } catch (err) {
          console.error('Error parsing SSE complete event:', err)
        }
      })

      // Handle generic messages (fallback)
      eventSource.onmessage = (event) => {
        try {
          if (!event.data) return
          const data = JSON.parse(event.data)

          // Handle error events
          if (data.error) {
            console.error('Recon log stream error event:', data.error)
            setError(STREAM_EVENT_ERROR)
            callbacksRef.current.onError?.(STREAM_EVENT_ERROR)
            return
          }

          // Handle completion events
          if (data.status) {
            applyScanEnd(queryClient, projectId, 'recon', data)
            callbacksRef.current.onComplete?.(data.status, data.error)
            return
          }

          // Handle log events (fallback for unnamed events)
          if (data.log) {
            const logEvent: ReconLogEvent = {
              log: data.log,
              timestamp: data.timestamp,
              phase: data.phase,
              phaseNumber: data.phaseNumber,
              isPhaseStart: data.isPhaseStart,
              level: data.level || 'info',
            }

            pushLog(logEvent)

            if (logEvent.isPhaseStart && logEvent.phase && logEvent.phaseNumber) {
              setCurrentPhase(logEvent.phase)
              setCurrentPhaseNumber(logEvent.phaseNumber)
              callbacksRef.current.onPhaseChange?.(logEvent.phase, logEvent.phaseNumber)
            }
          }
        } catch (err) {
          console.error('Error parsing SSE message:', err)
        }
      }

      eventSource.onerror = () => {
        setIsConnected(false)
        eventSource.close()

        // Attempt reconnection with exponential backoff
        if (reconnectAttempts.current < maxReconnectAttempts) {
          const delay = Math.min(1000 * Math.pow(2, reconnectAttempts.current), 10000)
          reconnectAttempts.current++
          setError(reconnectingText(reconnectAttempts.current, maxReconnectAttempts))

          reconnectTimeoutRef.current = setTimeout(() => {
            open()
          }, delay)
        } else {
          setError(LOG_STREAM_LOST)
          void describeStreamFailure(url).then(message => {
            // A newer connection (or an unmount) replaced this one meanwhile.
            if (eventSourceRef.current !== eventSource) return
            setError(message)
            callbacksRef.current.onError?.(message)
          })
        }
      }
    }
    open()
  }, [projectId, enabled, queryClient, logBuffer])

  // The phase state is reset when switching to a different project (the lines by the layout effect above)
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- SSE subscription: the reset runs in the commit that reconnects, so a late event from the old stream is cleared too
    setCurrentPhase(null)
    setCurrentPhaseNumber(null)
    setCurrentGroup(null)
    setGroupNumber(null)
    setTotalGroups(null)
    reconnectAttempts.current = 0
  }, [projectId])

  // Connect/disconnect when enabled or project changes
  useEffect(() => {
    if (enabled && projectId) {
      connect()
    }

    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close()
        eventSourceRef.current = null
      }
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current)
        reconnectTimeoutRef.current = null
      }
    }
  }, [enabled, projectId, connect])

  return {
    logBuffer,
    isConnected,
    error,
    clearLogs,
    currentPhase,
    currentPhaseNumber,
    currentGroup,
    groupNumber,
    totalGroups,
  }
}

export default useReconSSE
