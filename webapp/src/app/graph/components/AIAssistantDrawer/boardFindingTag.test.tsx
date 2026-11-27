/**
 * The chat's "added to the Priority Board" tag: the agent's `board_finding`
 * frame (sent when the chain writer promotes a finding of this run) becomes a
 * timeline item beside the step that found it, which links to the board row.
 * A frame without a finding id, or from another session's run, adds nothing;
 * the frame never ends a rate-limit wait, since it says nothing about the
 * run's progress.
 */
import React from 'react'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, renderHook, act } from '@testing-library/react'
import { MessageType } from '@/lib/websocket-types'
import type { ChatItem } from './types'
import type { BoardFindingItem } from './AgentTimeline'
import { AgentTimeline } from './AgentTimeline'
import { useWebSocketHandler } from './hooks/useWebSocketHandler'
import { useChatState } from './hooks/useChatState'
import { endsRateLimitWait } from './hooks/rateLimitWait'

vi.mock('next/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a>,
}))

afterEach(cleanup)

function handler(sessionId = 'session-1') {
  let items: ChatItem[] = []
  const setChatItems = vi.fn((update: ChatItem[] | ((prev: ChatItem[]) => ChatItem[])) => {
    items = typeof update === 'function' ? update(items) : update
  })
  const setRateLimitWait = vi.fn()
  const noop = vi.fn()
  const ref = { current: false }
  const { result } = renderHook(() => useWebSocketHandler({
    setChatItems, setIsLoading: noop, setIsStopped: noop, setIsStopping: noop,
    setCurrentPhase: noop, setIterationCount: noop, setAttackPathType: noop, setTodoList: noop,
    todoList: [], itemIdCounter: { current: 0 },
    setAwaitingApproval: noop, setApprovalRequest: noop, setAwaitingQuestion: noop, setQuestionRequest: noop,
    setAwaitingToolConfirmation: noop, setToolConfirmationRequest: noop,
    awaitingApprovalRef: ref, isProcessingApproval: ref, awaitingQuestionRef: ref, isProcessingQuestion: ref,
    awaitingToolConfirmationRef: ref, isProcessingToolConfirmation: ref,
    pendingApprovalToolId: { current: null }, pendingApprovalWaveId: { current: null },
    setRateLimitWait, sessionId,
  } as never))
  const send = (type: MessageType, payload: unknown) =>
    act(() => result.current.handleWebSocketMessage({ type, payload, timestamp: 't' } as never))
  return { send, items: () => items, setRateLimitWait }
}

const frame = {
  finding_id: 'agent-abc', project_id: 'p1', session_id: 'session-1', title: 'SQL injection in id',
  sighting_severity: 'critical', created: true, proven: true,
}

describe('the frame', () => {
  test('becomes a board-finding item in the chat', () => {
    const h = handler()
    h.send(MessageType.BOARD_FINDING, frame)
    expect(h.items()).toHaveLength(1)
    expect(h.items()[0]).toMatchObject({
      type: 'board_finding', findingId: 'agent-abc', projectId: 'p1', title: 'SQL injection in id',
      sightingSeverity: 'critical', created: true, proven: true,
    })
  })

  test('a tag from another session\'s run, or one naming no session, never lands in this chat', () => {
    const h = handler('session-2')
    h.send(MessageType.BOARD_FINDING, frame)
    h.send(MessageType.BOARD_FINDING, { ...frame, session_id: '' })
    expect(h.items()).toHaveLength(0)
  })

  test('a frame without a finding id adds nothing', () => {
    const h = handler()
    h.send(MessageType.BOARD_FINDING, { ...frame, finding_id: '' })
    h.send(MessageType.BOARD_FINDING, null)
    expect(h.items()).toHaveLength(0)
  })

  test('never ends a rate-limit wait', () => {
    expect(endsRateLimitWait(MessageType.BOARD_FINDING)).toBe(false)
    const h = handler()
    h.send(MessageType.BOARD_FINDING, frame)
    expect(h.setRateLimitWait).not.toHaveBeenCalledWith(null)
  })
})

describe('the timeline', () => {
  const item = (over: Partial<BoardFindingItem> = {}): BoardFindingItem => ({
    type: 'board_finding', id: 'b1', timestamp: new Date(), findingId: 'agent-abc', projectId: 'p1',
    title: 'SQL injection in id', sightingSeverity: 'critical', created: true, proven: false, ...over,
  })

  test('the tag sits inside the timeline group, never splitting it', () => {
    const { result } = renderHook(() => useChatState())
    act(() => result.current.setChatItems([
      { type: 'thinking', id: 't1', timestamp: new Date(), thought: 'x', reasoning: '', iteration: 1, phase: 'informational' } as never,
      item(),
      { type: 'thinking', id: 't2', timestamp: new Date(), thought: 'y', reasoning: '', iteration: 2, phase: 'informational' } as never,
    ]))
    expect(result.current.groupedChatItems).toHaveLength(1)
    expect(result.current.groupedChatItems[0].type).toBe('timeline')
  })

  test('a new row says it was added and links to the board row', () => {
    render(<AgentTimeline items={[item()]} isStreaming={false} />)
    const tag = screen.getByTestId('board-finding-tag')
    expect(tag).toHaveTextContent('Added to the Priority Board: SQL injection in id · critical')
    const link = screen.getByRole('link', { name: 'Open' })
    expect(link.getAttribute('href')).toContain('table=triage')
    expect(link.getAttribute('href')).toContain('finding=agent-abc')
    expect(link.getAttribute('href')).toContain('label=Vulnerability')
  })

  test('a re-sighting says so, and a demonstrated one says that too', () => {
    render(<AgentTimeline items={[item({ created: false, proven: true, sightingSeverity: 'medium' })]} isStreaming={false} />)
    // The finding keeps its highest severity; this sighting's is labelled as such.
    expect(screen.getByTestId('board-finding-tag')).toHaveTextContent('Seen again on the Priority Board, demonstrated: SQL injection in id · this sighting: medium')
  })

  test('the title is text, never markup', () => {
    render(<AgentTimeline items={[item({ title: '<img src=x onerror=alert(1)>' })]} isStreaming={false} />)
    expect(screen.getByTestId('board-finding-tag').querySelector('img')).toBeNull()
    expect(screen.getByTestId('board-finding-tag')).toHaveTextContent('<img src=x onerror=alert(1)>')
  })
})
