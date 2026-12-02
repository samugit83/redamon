/**
 * The chat timeline as a stream (DRAWER-4, S-6): the drawer's own state (useChatState) fed by the
 * socket's own handler (useWebSocketHandler).
 *
 * - A chunk changes one card: the timeline is not copied per chunk, and neither is the card's output.
 * - Any number of events in a frame is one render; a closed drawer renders none until it opens.
 * - At the cap the newest items stay; a restore or a new chat releases the previous session's
 *   items, the ones past the cap included.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { MessageType } from '@/lib/websocket-types'
import { DEFAULT_STREAM_CAP, StreamRing } from '@/lib/streamBuffer'
import { installManualFrames } from '@/lib/__testing__/animationFrames'
import type { ChatItem, Message } from '../types'
import type { ToolExecutionItem } from '../AgentTimeline'
import { useChatState } from './useChatState'
import { useWebSocketHandler } from './useWebSocketHandler'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})
const frames = installManualFrames()

const message = (i: number): Message => ({ type: 'message', id: `m-${i}`, role: 'assistant', content: `message ${i}`, timestamp: new Date(0) })

function useStreamingDrawer(paused: boolean) {
  const chat = useChatState({ paused })
  const noop = () => {}
  const ref = { current: false }
  const ws = useWebSocketHandler({
    setChatItems: chat.setChatItems, timeline: chat.timeline,
    setIsLoading: noop, setIsStopped: noop, setIsStopping: noop,
    setCurrentPhase: noop, setIterationCount: noop, setAttackPathType: noop, setTodoList: noop,
    todoList: [], itemIdCounter: chat.itemIdCounter,
    setAwaitingApproval: noop, setApprovalRequest: noop, setAwaitingQuestion: noop, setQuestionRequest: noop,
    setAwaitingToolConfirmation: noop, setToolConfirmationRequest: noop,
    awaitingApprovalRef: ref, isProcessingApproval: ref, awaitingQuestionRef: ref, isProcessingQuestion: ref,
    awaitingToolConfirmationRef: ref, isProcessingToolConfirmation: ref,
    pendingApprovalToolId: { current: null }, pendingApprovalWaveId: { current: null },
    answerUndo: { current: { approval: null, question: null, toolConfirmation: null, fireteam: {} } },
  })
  return { ...chat, ws }
}

function renderDrawer(paused = false) {
  let renders = 0
  const hook = renderHook(({ paused }) => { renders++; return useStreamingDrawer(paused) }, { initialProps: { paused } })
  const send = (type: MessageType, payload: unknown) =>
    hook.result.current.ws.handleWebSocketMessage({ type, payload, timestamp: 't' } as never)
  return { ...hook, send, renders: () => renders }
}

const toolCard = (items: readonly ChatItem[]) => items.find((it): it is ToolExecutionItem => it.type === 'tool_execution')!

describe('a tool streaming its output', () => {
  test('many chunks are one render per frame, and no chunk copies the timeline or the output', () => {
    const drawer = renderDrawer()
    act(() => drawer.result.current.setChatItems(Array.from({ length: 300 }, (_, i) => message(i))))
    act(() => drawer.send(MessageType.TOOL_START, { tool_name: 'execute_nmap', tool_args: {}, step_id: 'S1' }))
    frames.run()

    const windowCopies = vi.spyOn(StreamRing.prototype, 'items')
    const wholeTimeline = vi.spyOn(StreamRing.prototype, 'transform')
    const before = drawer.renders()
    act(() => { for (let i = 0; i < 1_000; i++) drawer.send(MessageType.TOOL_OUTPUT_CHUNK, { tool_name: 'execute_nmap', chunk: `${i},`, step_id: 'S1' }) })
    expect(drawer.renders()).toBe(before)
    frames.run()

    expect(drawer.renders()).toBe(before + 1)
    expect(windowCopies).toHaveBeenCalledTimes(1)
    expect(wholeTimeline).not.toHaveBeenCalled()
    const card = toolCard(drawer.result.current.chatItems)
    expect(card.output_chunks).toHaveLength(1)
    expect(card.output_chunks.join('')).toBe(Array.from({ length: 1_000 }, (_, i) => `${i},`).join(''))
  })

  test('a chunk leaves every other item as it was, so their views keep their memo', () => {
    const drawer = renderDrawer()
    act(() => drawer.result.current.setChatItems([message(1), message(2)]))
    act(() => drawer.send(MessageType.TOOL_START, { tool_name: 'execute_curl', tool_args: {}, step_id: 'S1' }))
    frames.run()
    const [first, second] = drawer.result.current.chatItems
    const groups = drawer.result.current.groupedChatItems

    act(() => drawer.send(MessageType.TOOL_OUTPUT_CHUNK, { tool_name: 'execute_curl', chunk: 'HTTP/1.1 200', step_id: 'S1' }))
    frames.run()
    expect(drawer.result.current.chatItems[0]).toBe(first)
    expect(drawer.result.current.chatItems[1]).toBe(second)
    expect(drawer.result.current.groupedChatItems[0]).toBe(groups[0])
    expect(drawer.result.current.groupedChatItems[1]).toBe(groups[1])
    expect(drawer.result.current.groupedChatItems[2]).not.toBe(groups[2])
  })
})

describe('a closed drawer', () => {
  test('renders nothing per event, and shows them all when it opens', () => {
    const drawer = renderDrawer(true)
    const before = drawer.renders()
    act(() => {
      drawer.send(MessageType.TOOL_START, { tool_name: 'execute_nmap', tool_args: {}, step_id: 'S1' })
      for (let i = 0; i < 200; i++) drawer.send(MessageType.TOOL_OUTPUT_CHUNK, { tool_name: 'execute_nmap', chunk: 'x', step_id: 'S1' })
    })
    expect(frames.pending).toBe(0)
    frames.run()
    expect(drawer.renders()).toBe(before)
    expect(drawer.result.current.chatItems).toEqual([])

    drawer.rerender({ paused: false })
    expect(toolCard(drawer.result.current.chatItems).output_chunks.join('')).toBe('x'.repeat(200))
  })
})

describe('the cap and a session switch', () => {
  test('past the cap the newest items stay on screen, the oldest are kept for "load earlier"', () => {
    const drawer = renderDrawer()
    act(() => { for (let i = 0; i < DEFAULT_STREAM_CAP + 20; i++) drawer.send(MessageType.FILE_READY, { filepath: `/f/${i}`, filename: `${i}` }) })
    frames.run()
    const items = drawer.result.current.chatItems
    expect(items).toHaveLength(DEFAULT_STREAM_CAP)
    expect(items.at(-1)).toMatchObject({ filename: `${DEFAULT_STREAM_CAP + 19}` })
    expect(drawer.result.current.earlierCount).toBe(20)
    expect(drawer.result.current.loadEarlier(2).map(it => (it as { filename: string }).filename)).toEqual(['18', '19'])
  })

  test('a restored session replaces the previous one, which is released, earlier items included', () => {
    const drawer = renderDrawer()
    act(() => drawer.result.current.setChatItems(Array.from({ length: DEFAULT_STREAM_CAP + 50 }, (_, i) => message(i))))
    frames.run()
    expect(drawer.result.current.earlierCount).toBe(50)

    const next = [message(-1), message(-2)]
    act(() => drawer.result.current.setChatItems(next))
    frames.run()
    expect(drawer.result.current.chatItems).toEqual(next)
    expect(drawer.result.current.earlierCount).toBe(0)
    expect(drawer.result.current.loadEarlier(10)).toEqual([])

    act(() => drawer.result.current.resetChatState())
    frames.run()
    expect(drawer.result.current.chatItems).toEqual([])
  })
})
