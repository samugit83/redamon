/**
 * A tool the agent ran can open or close a shell session. The sessions list polls every 10 s while it
 * lists none, so the drawer's socket tells it at once: each tool completion (debounced with the graph
 * refetch, so a wave of tools reads once) calls `onShellSessionsMayChange`, which the drawer wires to
 * an invalidation of the agent sessions query.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { MessageType } from '@/lib/websocket-types'
import { useWebSocketHandler } from './useWebSocketHandler'
import { ringTimeline } from './__testing__/chatTimeline'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

function handler() {
  const noop = vi.fn()
  const ref = { current: false }
  const onShellSessionsMayChange = vi.fn()
  const onGraphMutation = vi.fn()
  const { result } = renderHook(() => useWebSocketHandler({
    setChatItems: noop, timeline: ringTimeline().timeline, setIsLoading: noop, setIsStopped: noop, setIsStopping: noop,
    setCurrentPhase: noop, setIterationCount: noop, setAttackPathType: noop, setTodoList: noop,
    todoList: [], itemIdCounter: { current: 0 },
    setAwaitingApproval: noop, setApprovalRequest: noop, setAwaitingQuestion: noop, setQuestionRequest: noop,
    setAwaitingToolConfirmation: noop, setToolConfirmationRequest: noop,
    awaitingApprovalRef: ref, isProcessingApproval: ref, awaitingQuestionRef: ref, isProcessingQuestion: ref,
    awaitingToolConfirmationRef: ref, isProcessingToolConfirmation: ref,
    pendingApprovalToolId: { current: null }, pendingApprovalWaveId: { current: null },
    onGraphMutation, onShellSessionsMayChange,
  } as never))
  const send = (type: MessageType, payload: unknown) =>
    act(() => result.current.handleWebSocketMessage({ type, payload, timestamp: 't' } as never))
  return { send, onShellSessionsMayChange, onGraphMutation }
}

describe('the shell sessions after a tool', () => {
  test('a tool completion asks for the sessions again, once per burst', () => {
    vi.useFakeTimers()
    const h = handler()
    h.send(MessageType.TOOL_COMPLETE, { tool_name: 'metasploit_console', success: true, output_summary: 'session 1 opened' })
    h.send(MessageType.TOOL_COMPLETE, { tool_name: 'kali_shell', success: true, output_summary: 'ok' })
    expect(h.onShellSessionsMayChange).not.toHaveBeenCalled()
    act(() => { vi.advanceTimersByTime(500) })
    expect(h.onShellSessionsMayChange).toHaveBeenCalledTimes(1)
    expect(h.onGraphMutation).toHaveBeenCalledTimes(1)
  })

  test('a Fireteam member\'s tool completion does too; a thought does not', () => {
    vi.useFakeTimers()
    const h = handler()
    h.send(MessageType.THINKING, { iteration: 1, phase: 'exploitation', thought: 't', reasoning: 'r' })
    act(() => { vi.advanceTimersByTime(1_000) })
    expect(h.onShellSessionsMayChange).not.toHaveBeenCalled()
    h.send(MessageType.FIRETEAM_TOOL_COMPLETE, { fireteam_id: 'f1', member_id: 'm1', tool_name: 'kali_shell', success: true })
    act(() => { vi.advanceTimersByTime(500) })
    expect(h.onShellSessionsMayChange).toHaveBeenCalledTimes(1)
  })
})
