/**
 * useAgentWebSocket Hook
 *
 * Custom React hook for managing WebSocket connection to the RedAmon agent backend.
 * Provides automatic reconnection, message handling, and type-safe communication.
 */

import { useEffect, useLayoutEffect, useRef, useCallback, useState } from 'react'
import { buildAgentWsUrl } from './agentWsUrl'
import { SESSION_MOVED_CODE, describeWsClose, wsUrlForDisplay } from './agentWsClose'
import { ApiError } from '@/lib/apiError'
import { mintWsTicket, type WsTicketResult } from '@/lib/wsTicket'
import {
  MessageType,
  ConnectionStatus,
  type ServerMessage,
  type ClientMessage,
  type InitPayload,
  type QueryPayload,
  type ApprovalPayload,
  type AnswerPayload,
  type ConnectedPayload,
  isServerMessage,
} from '@/lib/websocket-types'

/** Client -> server messages that must reach the agent even when the socket is
 *  down at the moment of the click: they wait in an outbox and go out right
 *  after the next CONNECTED. Dropping them silently left Stop doing nothing. */
const OUTBOX_TYPES = new Set<MessageType>([
  MessageType.STOP,
  MessageType.TOOL_STOP,
  MessageType.GUIDANCE,
  MessageType.SKILL_INJECT,
])
const OUTBOX_MAX = 20

export const PING_INTERVAL_MS = 30_000
/** No PONG for this long means the socket is dead even though the browser
 *  still reports it open (half-open TCP): reconnect instead of waiting. */
export const PONG_TIMEOUT_MS = 75_000

const TICKET_REFUSED = 'Could not get a ticket for the agent connection'

/**
 * How long after its mint started a primed ticket may still open its socket. A ticket lives 60 s
 * (lib/auth.ts), and the mint answers before the socket can use it, so this leaves the init room.
 */
export const PRIMED_TICKET_MAX_AGE_MS = 45_000

const NOTHING_PRIMED = () => {}

/** The mint's own refusal (expired session, no project access, a version
 *  activation in progress), named as the reason the socket is not connected. */
function ticketRefusal(err: ApiError): ApiError {
  const reason = err.reason.startsWith(TICKET_REFUSED) ? err.reason : `${TICKET_REFUSED}: ${err.reason}`
  return new ApiError({ reason, status: err.status, code: err.code, upstreamStatus: err.upstreamStatus, body: err.body })
}

/** The agent's 1008, told by its reason: the update hint only where a missing
 *  ticket secret is the cause. */
function authFailureText(ticketMissing: boolean, reason: string): string {
  if (ticketMissing) {
    return 'Agent WebSocket authentication failed: no session ticket was issued. Run ./redamon.sh update to generate AGENT_WS_TICKET_SECRET, then restart the webapp and agent.'
  }
  if (reason === 'ticket auth not configured') {
    return 'Agent WebSocket authentication failed: the agent has no AGENT_WS_TICKET_SECRET. Run ./redamon.sh update, then restart the agent.'
  }
  if (!reason || reason === 'Invalid or missing ticket') {
    return `Agent WebSocket authentication failed: the agent rejected the session ticket (${describeWsClose(1008, reason)}). Check that AGENT_WS_TICKET_SECRET matches for the webapp and agent containers.`
  }
  return `Agent WebSocket authentication failed (${describeWsClose(1008, reason)})`
}

// =============================================================================
// HOOK CONFIGURATION
// =============================================================================

interface UseAgentWebSocketConfig {
  userId: string
  projectId: string
  sessionId: string
  graphViewCypher?: string
  enabled?: boolean
  /** A run is in progress: a graph-view change then waits for it to end
   *  instead of reconnecting, which would drop live events mid-run. */
  runActive?: boolean
  onMessage?: (message: ServerMessage) => void
  onError?: (error: Error) => void
  onConnect?: (payload: ConnectedPayload) => void
  onDisconnect?: () => void
  maxReconnectAttempts?: number
  reconnectInterval?: number
}

export interface AgentSocketClose {
  code: number
  /** Written by the agent (fixed text), empty for a bare drop. */
  reason: string
}

interface UseAgentWebSocketReturn {
  status: ConnectionStatus
  isConnected: boolean
  reconnectAttempt: number
  error: Error | null
  /** The last close since the socket was connected, kept across reconnect attempts. */
  lastClose: AgentSocketClose | null
  /** The URL dialed, without its query. */
  url: string | null
  /**
   * Another socket of the person took this session over (SESSION_MOVED_CODE): nothing is redialed
   * until `reconnect` takes it back, or the session changes.
   */
  openElsewhere: boolean
  sendQuery: (question: string) => void
  // Decisions return false when they were not sent (no authenticated socket):
  // they are never queued, a stale approval must not land on a later request.
  sendApproval: (decision: 'approve' | 'modify' | 'abort', modification?: string) => boolean
  sendToolConfirmation: (decision: 'approve' | 'modify' | 'reject', modifications?: Record<string, unknown>) => boolean
  sendFireteamMemberConfirmation: (wave_id: string, member_id: string, decision: 'approve' | 'reject', modifications?: Record<string, unknown>) => boolean
  sendAnswer: (answer: string) => boolean
  sendGuidance: (message: string) => void
  sendSkillInject: (payload: { skill_id: string; skill_name: string; content: string }) => void
  sendStop: () => void
  sendResume: () => void
  sendToolStop: (tool_name: string, wave_id?: string, step_index?: number) => void
  disconnect: () => void
  reconnect: () => void
  /**
   * Starts the ticket mint for a session the person just opened, before its socket exists, so the
   * mint runs beside the session's reads instead of after them (P1-12). Only the socket of that
   * session, under the same user and project, takes it, once; any other socket mints its own. The
   * answer discards it: a restore overtaken by another click, or one that opens no socket of that
   * session, drops its ticket unused. The session on the socket now is never primed.
   */
  primeTicket: (sessionId: string) => () => void
}

// =============================================================================
// WEBSOCKET HOOK
// =============================================================================

export function useAgentWebSocket({
  userId,
  projectId,
  sessionId,
  graphViewCypher,
  enabled = true,
  runActive = false,
  onMessage,
  onError,
  onConnect,
  onDisconnect,
  maxReconnectAttempts = 5,
  reconnectInterval = 3000,
}: UseAgentWebSocketConfig): UseAgentWebSocketReturn {
  const [status, setStatus] = useState<ConnectionStatus>(ConnectionStatus.DISCONNECTED)
  const [reconnectAttempt, setReconnectAttempt] = useState(0)
  // What every retry decision reads. A socket's handlers and its ping timer
  // outlive the render that made them: a count read from that render would
  // still hold the attempts used before the socket connected, and give up at
  // its next drop.
  const reconnectAttemptRef = useRef(0)
  const setAttempts = useCallback((n: number) => {
    reconnectAttemptRef.current = n
    setReconnectAttempt(n)
  }, [])
  const [error, setError] = useState<Error | null>(null)
  const [lastClose, setLastClose] = useState<AgentSocketClose | null>(null)
  const [url, setUrl] = useState<string | null>(null)
  const urlRef = useRef<string | null>(null)
  // The session a newer socket of the person took over, while this hook is still on it.
  const [movedKey, setMovedKey] = useState<string | null>(null)
  const openElsewhereRef = useRef(false)

  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null)
  const isIntentionalDisconnect = useRef(false)
  const isAuthenticatedRef = useRef(false)
  const pingIntervalRef = useRef<NodeJS.Timeout | null>(null)
  // Set when the ticket mint came back empty, so the agent's 1008 rejection can
  // name the actual cause instead of a generic auth error.
  const ticketMissingRef = useRef(false)
  // Each queued message remembers its session: a Stop clicked while
  // disconnected must never reach another session the page switched to.
  const outboxRef = useRef<{ sessionKey: string; message: ClientMessage }[]>([])
  const sessionKey = `${userId}:${projectId}:${sessionId}`
  const sessionKeyRef = useRef(sessionKey)
  const lastPongAtRef = useRef(0)
  const connectRef = useRef<() => void>(() => {})
  // A ticket minted ahead for one session's socket (primeTicket); at most one at a time.
  const primedRef = useRef<{ key: string; at: number; minted: Promise<WsTicketResult> } | null>(null)
  // Read at init time, so a view change does not have to rebuild sendInit.
  const graphViewCypherRef = useRef(graphViewCypher)
  // The view the live connection was opened with (see the view effect below).
  const appliedViewRef = useRef(graphViewCypher)

  // Get WebSocket URL - auto-detect from browser location so it works on any
  // machine. The chat socket authenticates via the init frame (not a URL ticket).
  const getWebSocketUrl = useCallback(() => buildAgentWsUrl('/ws/agent'), [])

  // Send a message to the server
  const sendMessage = useCallback(<T = unknown>(type: MessageType, payload: T) => {
    const message: ClientMessage<T> = { type, payload }
    const ready = wsRef.current && wsRef.current.readyState === WebSocket.OPEN
      && (isAuthenticatedRef.current || type === MessageType.INIT)
    if (!ready) {
      if (OUTBOX_TYPES.has(type) && outboxRef.current.length < OUTBOX_MAX) {
        outboxRef.current.push({ sessionKey: sessionKeyRef.current, message })
      }
      return
    }
    wsRef.current!.send(JSON.stringify(message))
  }, [])

  const flushOutbox = useCallback(() => {
    const queued = outboxRef.current
    outboxRef.current = []
    for (const { sessionKey: key, message } of queued) {
      if (key === sessionKeyRef.current) sendMessage(message.type, message.payload)
    }
  }, [sendMessage])

  // One backoff and one attempt cap for a socket that closed, a socket that
  // stopped answering pings, and a ticket mint that got no answer. `last`
  // names that failure once the cap is reached.
  const retryOrFail = useCallback((last: string) => {
    const used = reconnectAttemptRef.current
    if (!isIntentionalDisconnect.current && enabled && used < maxReconnectAttempts) {
      setStatus(ConnectionStatus.RECONNECTING)
      setAttempts(used + 1)

      // The latest connect: it dials with the session and settings shown now.
      reconnectTimeoutRef.current = setTimeout(() => {
        connectRef.current()
      }, reconnectInterval)
    } else if (used >= maxReconnectAttempts) {
      setStatus(ConnectionStatus.FAILED)
      const maxRetriesError = new Error(
        `Max reconnection attempts reached (last ${last})`
        + (urlRef.current ? ` · ${urlRef.current}` : ''),
      )
      setError(maxRetriesError)
      onError?.(maxRetriesError)
    }
  }, [enabled, maxReconnectAttempts, reconnectInterval, onError, setAttempts])

  // Send initialization message.
  // STRIDE S6: fetch a short-lived ticket (JWT cookie sent automatically) and
  // include it so the agent can authenticate the socket. A ticketless init is
  // still sent, but the agent FAILS CLOSED and rejects it with close code 1008
  // (see handleClose) - it does not fail open, whatever the mint side says.
  const sendInit = useCallback(async (ws: WebSocket) => {
    // The mint can answer after `ws` was replaced (a new session, a view
    // change, a reconnect). Its answer then belongs to no socket: an init sent
    // now would re-bind the newer socket to this session, and the agent
    // follows the last init it gets.
    const forKey = `${userId}:${projectId}:${sessionId}`
    const stale = () => wsRef.current !== ws || sessionKeyRef.current !== forKey
    if (isAuthenticatedRef.current || stale()) return

    // A ticket primed for this very socket is taken once. Only a ticket it got is used: a refusal or
    // no answer is asked again now, so what the socket shows is the mint's answer at connect time.
    const primed = primedRef.current?.key === forKey ? primedRef.current : null
    if (primed) primedRef.current = null
    const mintNow = () => mintWsTicket(projectId, sessionId, 'agent')
    const minted = primed && Date.now() - primed.at < PRIMED_TICKET_MAX_AGE_MS
      ? await primed.minted.then((answer) => (answer.ok ? answer : mintNow()))
      : await mintNow()
    if (stale()) return
    if (!minted.ok) {
      // A ticketless init would only earn the agent's 1008 and the wrong
      // hint; the mint already says why.
      ws.onopen = null
      ws.onmessage = null
      ws.onerror = null
      ws.onclose = null
      ws.close()
      wsRef.current = null
      if (minted.error.status === 0) {
        // No answer at all, whatever the cause: the browser dropped or
        // cancelled the request. Chromium aborts every request in flight with
        // ERR_NETWORK_CHANGED when a host address appears or goes away, so on
        // a Docker host a container on a bridge network starting or stopping
        // can do it. A blip, retried like a dropped socket; only an answered
        // refusal stops here.
        setStatus(ConnectionStatus.DISCONNECTED)
        retryOrFail(`ticket mint: no answer from the webapp, ${minted.error.code ?? 'network_error'}`)
        return
      }
      const refusal = ticketRefusal(minted.error)
      setStatus(ConnectionStatus.FAILED)
      setError(refusal)
      onError?.(refusal)
      return
    }
    // Null on success: the webapp has no ticket secret. The init still goes
    // out, and the agent's 1008 is then explained by ticketMissingRef.
    const ticket = minted.ticket ?? undefined
    ticketMissingRef.current = !ticket

    const initPayload: InitPayload = {
      user_id: userId,
      project_id: projectId,
      session_id: sessionId,
      ...(ticket && { ticket }),
      ...(graphViewCypherRef.current && { graph_view_cypher: graphViewCypherRef.current }),
    }
    appliedViewRef.current = graphViewCypherRef.current

    sendMessage(MessageType.INIT, initPayload)
  }, [userId, projectId, sessionId, sendMessage, onError, retryOrFail])

  // Public API: Send query
  const sendQuery = useCallback((question: string) => {
    if (!isAuthenticatedRef.current) {
      return
    }

    const queryPayload: QueryPayload = { question }
    sendMessage(MessageType.QUERY, queryPayload)
  }, [sendMessage])

  // Public API: Send approval
  const sendApproval = useCallback((decision: 'approve' | 'modify' | 'abort', modification?: string) => {
    if (!isAuthenticatedRef.current) {
      return false
    }

    const approvalPayload: ApprovalPayload = { decision, modification }
    sendMessage(MessageType.APPROVAL, approvalPayload)
    return true
  }, [sendMessage])

  // Public API: Send tool confirmation
  const sendToolConfirmation = useCallback((decision: 'approve' | 'modify' | 'reject', modifications?: Record<string, unknown>) => {
    if (!isAuthenticatedRef.current) {
      return false
    }

    const payload: { decision: typeof decision; modifications?: Record<string, unknown> } = { decision }
    if (modifications) payload.modifications = modifications
    sendMessage(MessageType.TOOL_CONFIRMATION, payload)
    return true
  }, [sendMessage])

  // Public API: Send a single fireteam member's dangerous-tool decision.
  // Unlike sendToolConfirmation, this does NOT pause the parent graph -
  // other members keep running while this one resumes on approve/reject.
  const sendFireteamMemberConfirmation = useCallback((
    wave_id: string,
    member_id: string,
    decision: 'approve' | 'reject',
    modifications?: Record<string, unknown>,
  ) => {
    if (!isAuthenticatedRef.current) return false
    const payload: { wave_id: string; member_id: string; decision: typeof decision; modifications?: Record<string, unknown> } = { wave_id, member_id, decision }
    if (modifications) payload.modifications = modifications
    sendMessage(MessageType.FIRETEAM_MEMBER_CONFIRMATION, payload)
    return true
  }, [sendMessage])

  // Public API: Send answer
  const sendAnswer = useCallback((answer: string) => {
    if (!isAuthenticatedRef.current) {
      return false
    }

    const answerPayload: AnswerPayload = { answer }
    sendMessage(MessageType.ANSWER, answerPayload)
    return true
  }, [sendMessage])

  // Public API: Send guidance (steer agent while it's working)
  const sendGuidance = useCallback((message: string) => {
    sendMessage(MessageType.GUIDANCE, { message })
  }, [sendMessage])

  // Public API: Send skill injection (push Chat Skill content into guidance queue)
  const sendSkillInject = useCallback((payload: { skill_id: string; skill_name: string; content: string }) => {
    sendMessage(MessageType.SKILL_INJECT, payload)
  }, [sendMessage])

  // Public API: Stop agent execution
  const sendStop = useCallback(() => {
    sendMessage(MessageType.STOP, {})
  }, [sendMessage])

  // Public API: Resume agent execution from checkpoint
  const sendResume = useCallback(() => {
    if (!isAuthenticatedRef.current) return
    sendMessage(MessageType.RESUME, {})
  }, [sendMessage])

  // Public API: Stop a single tool (same semantics as the global Stop button
  // but scoped to one tool_execution card). Backend cancels just that tool
  // task; the tool completes with success=false and the agent flow proceeds.
  const sendToolStop = useCallback((tool_name: string, wave_id?: string, step_index?: number) => {
    const payload: { tool_name: string; wave_id?: string; step_index?: number } = { tool_name }
    if (wave_id) payload.wave_id = wave_id
    if (step_index !== undefined && step_index !== null) payload.step_index = step_index
    sendMessage(MessageType.TOOL_STOP, payload)
  }, [sendMessage])

  // Stop ping interval
  const stopPingInterval = useCallback(() => {
    if (pingIntervalRef.current) {
      clearInterval(pingIntervalRef.current)
      pingIntervalRef.current = null
    }
  }, [])

  // Start ping interval for keep-alive
  const startPingInterval = useCallback(() => {
    if (pingIntervalRef.current) {
      clearInterval(pingIntervalRef.current)
    }

    lastPongAtRef.current = Date.now()
    pingIntervalRef.current = setInterval(() => {
      const ws = wsRef.current
      if (!ws || ws.readyState !== WebSocket.OPEN) return
      if (Date.now() - lastPongAtRef.current > PONG_TIMEOUT_MS) {
        // The agent stopped answering on this socket: a half-open connection
        // never fires onclose, so the page would sit on a stale timeline. It
        // is dropped like a closed one, through the same backoff and cap.
        ws.onopen = null
        ws.onmessage = null
        ws.onerror = null
        ws.onclose = null
        ws.close()
        wsRef.current = null
        isAuthenticatedRef.current = false
        stopPingInterval()
        setStatus(ConnectionStatus.DISCONNECTED)
        retryOrFail(`no answer to pings for ${PONG_TIMEOUT_MS / 1000} s`)
        return
      }
      sendMessage(MessageType.PING, {})
    }, PING_INTERVAL_MS)
  }, [sendMessage, stopPingInterval, retryOrFail])

  // Handle incoming messages
  const handleMessage = useCallback((event: MessageEvent) => {
    try {
      const data = JSON.parse(event.data)

      if (!isServerMessage(data)) {
        return
      }

      const message = data as ServerMessage


      // Handle CONNECTED message
      if (message.type === MessageType.CONNECTED) {
        isAuthenticatedRef.current = true
        setStatus(ConnectionStatus.CONNECTED)
        setAttempts(0)
        setError(null)
        setLastClose(null)
        setMovedKey(null)
        startPingInterval()
        flushOutbox()
        onConnect?.(message.payload as ConnectedPayload)
      }

      // Handle PONG message
      if (message.type === MessageType.PONG) {
        lastPongAtRef.current = Date.now()
        return // Don't forward pong to message handler
      }

      // Forward message to handler
      onMessage?.(message)

    } catch (err) {
    }
  }, [onMessage, onConnect, startPingInterval, flushOutbox, setAttempts])

  // Handle WebSocket errors
  const handleError = useCallback((event: Event) => {
    const error = new Error('WebSocket error occurred')
    setError(error)
    onError?.(error)
  }, [onError])

  // Handle WebSocket close
  const handleClose = useCallback((event: CloseEvent) => {

    isAuthenticatedRef.current = false
    stopPingInterval()
    wsRef.current = null
    setStatus(ConnectionStatus.DISCONNECTED)
    setLastClose({ code: event.code, reason: event.reason || '' })
    onDisconnect?.()

    // 1008 = the agent refused the init frame (ws_ticket verification). It is a
    // configuration failure, not a blip: retrying just parks the UI on
    // "Connecting..." forever, which is how a missing AGENT_WS_TICKET_SECRET
    // reached users as a silent hang. Stop and say what is wrong.
    if (event.code === 1008) {
      const authError = new Error(authFailureText(ticketMissingRef.current, event.reason || ''))
      setStatus(ConnectionStatus.FAILED)
      setError(authError)
      onError?.(authError)
      return
    }
    if (event.code === SESSION_MOVED_CODE) {
      openElsewhereRef.current = true
      setMovedKey(sessionKeyRef.current)
      return
    }

    retryOrFail(describeWsClose(event.code, event.reason))
  }, [stopPingInterval, onDisconnect, onError, retryOrFail])

  // Connect to WebSocket
  const connect = useCallback(() => {
    // Close existing connection - detach handlers first to prevent
    // the old close event from clobbering the new connection
    if (wsRef.current) {
      wsRef.current.onopen = null
      wsRef.current.onmessage = null
      wsRef.current.onerror = null
      wsRef.current.onclose = null
      wsRef.current.close()
      wsRef.current = null
    }

    // Clear reconnect timeout
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }
    // The replaced socket's pings: left running, a pong timeout would keep
    // replacing every newer socket that has not connected yet.
    stopPingInterval()

    // Reset authentication state for new connection
    isAuthenticatedRef.current = false
    openElsewhereRef.current = false

    try {
      const wsUrl = getWebSocketUrl()
      urlRef.current = wsUrlForDisplay(wsUrl)
      setUrl(urlRef.current)

      setStatus(ConnectionStatus.CONNECTING)
      setError(null)

      const ws = new WebSocket(wsUrl)
      wsRef.current = ws

      ws.onopen = () => {
        sendInit(ws)
      }

      ws.onmessage = handleMessage
      ws.onerror = handleError
      ws.onclose = handleClose

    } catch (err) {
      const connectionError = err instanceof Error ? err : new Error('Failed to create WebSocket')
      setError(connectionError)
      setStatus(ConnectionStatus.FAILED)
      onError?.(connectionError)
    }
  }, [getWebSocketUrl, sendInit, handleMessage, handleError, handleClose, onError, stopPingInterval])

  // The latest values for handlers and timers that outlive their render. A layout effect, so
  // they are current before any effect of the same commit (the view effect calls connectRef).
  useLayoutEffect(() => {
    sessionKeyRef.current = sessionKey
    graphViewCypherRef.current = graphViewCypher
    connectRef.current = connect
  })

  // Public API: Disconnect
  const disconnect = useCallback(() => {
    isIntentionalDisconnect.current = true
    stopPingInterval()

    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }

    if (wsRef.current) {
      wsRef.current.onopen = null
      wsRef.current.onmessage = null
      wsRef.current.onerror = null
      wsRef.current.onclose = null
      wsRef.current.close()
      wsRef.current = null
    }

    isAuthenticatedRef.current = false
    setStatus(ConnectionStatus.DISCONNECTED)
    setAttempts(0)
  }, [stopPingInterval, setAttempts])

  const primeTicket = useCallback((forSessionId: string) => {
    const key = `${userId}:${projectId}:${forSessionId}`
    if (!userId || !projectId || !forSessionId || key === sessionKeyRef.current) return NOTHING_PRIMED
    const entry = { key, at: Date.now(), minted: mintWsTicket(projectId, forSessionId, 'agent') }
    primedRef.current = entry
    return () => {
      if (primedRef.current === entry) primedRef.current = null
    }
  }, [userId, projectId])

  // Public API: Reconnect
  const reconnect = useCallback(() => {
    isIntentionalDisconnect.current = false
    setMovedKey(null)
    setAttempts(0)
    connect()
  }, [connect, setAttempts])

  // Connect when enabled
  useEffect(() => {
    if (enabled) {
      isIntentionalDisconnect.current = false
      connect()
    } else {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- WebSocket subscription: opening or closing the socket sets its connection status
      disconnect()
    }

    // Cleanup on unmount
    return () => {
      isIntentionalDisconnect.current = true
      stopPingInterval()

      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current)
      }

      if (wsRef.current) {
        wsRef.current.onopen = null
        wsRef.current.onmessage = null
        wsRef.current.onerror = null
        wsRef.current.onclose = null
        wsRef.current.close()
        // A mint still in flight then finds its socket stale and does nothing.
        wsRef.current = null
      }
    }
  }, [enabled, userId, projectId, sessionId]) // Reconnect if the session changes

  // The graph view is sent in INIT, so a new view needs a new connection, but
  // not in the middle of a run: that reconnect drops the live stream exactly
  // when it matters. A change made during a run applies once the run ends.
  useEffect(() => {
    // A session open elsewhere is not taken back by a view change: the view applies when it is.
    if (!enabled || runActive || openElsewhereRef.current || appliedViewRef.current === graphViewCypher) return
    connectRef.current()
  }, [enabled, runActive, graphViewCypher])

  return {
    status,
    isConnected: status === ConnectionStatus.CONNECTED,
    reconnectAttempt,
    error,
    lastClose,
    url,
    openElsewhere: movedKey === sessionKey && status === ConnectionStatus.DISCONNECTED,
    sendQuery,
    sendApproval,
    sendToolConfirmation,
    sendFireteamMemberConfirmation,
    sendAnswer,
    sendGuidance,
    sendSkillInject,
    sendStop,
    sendResume,
    sendToolStop,
    disconnect,
    reconnect,
    primeTicket,
  }
}
