/**
 * How the chat renders a long or streaming timeline (S-4, DRAWER-2):
 *
 * - a restored timeline shows its newest items first, older ones on scroll or on request;
 * - a message's Markdown is parsed again only when its text changes, and a streaming update
 *   re-renders the one card it changed;
 * - a tool's output is not rendered until its card is opened.
 */
import React, { createRef } from 'react'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, act, cleanup } from '@testing-library/react'
import type { ChatItem, Message } from './types'
import type { PlanWaveItem, ToolExecutionItem } from './AgentTimeline'
import { groupChatItems } from './hooks/useChatState'

const parsed = vi.hoisted(() => [] as string[])
vi.mock('react-markdown', () => ({
  default: ({ children }: { children: string }) => {
    parsed.push(children)
    return <p>{children}</p>
  },
}))

const cardRenders = vi.hoisted(() => new Map<string, number>())
vi.mock('./ToolExecutionCard', async (orig) => {
  const real = (await orig()) as typeof import('./ToolExecutionCard')
  return {
    ToolExecutionCard: (props: React.ComponentProps<typeof real.ToolExecutionCard>) => {
      cardRenders.set(props.item.id, (cardRenders.get(props.item.id) ?? 0) + 1)
      return <real.ToolExecutionCard {...props} />
    },
  }
})

const { ChatArea, FIRST_ITEMS_SHOWN, MORE_ITEMS_STEP, MAX_ITEMS_SHOWN } = await import('./ChatArea')

afterEach(() => {
  cleanup()
  parsed.length = 0
  cardRenders.clear()
  vi.unstubAllGlobals()
})

const message = (i: number, content = `message ${i}`): Message => ({
  type: 'message', id: `m-${i}`, role: 'assistant', content, timestamp: new Date(0),
})
const tool = (id: string, over: Partial<ToolExecutionItem> = {}): ToolExecutionItem => ({
  type: 'tool_execution', id, timestamp: new Date(0), tool_name: 'execute_curl', tool_args: { url: 'http://192.0.2.10/' },
  status: 'success', output_chunks: [`output of ${id}`], ...over,
})

// The drawer's own set changes only when the socket connects.
const NO_MISSING_KEYS = new Set<string>()

function view(items: readonly ChatItem[], generation = 1) {
  return (
    <ChatArea
      messagesContainerRef={createRef<HTMLDivElement>()}
      messagesEndRef={createRef<HTMLDivElement>()}
      checkIfAtBottom={() => true}
      chatItems={items}
      groupedChatItems={groupChatItems(items)}
      history={{ generation, earlierCount: 0, droppedCount: 0, loadEarlier: () => [] }}
      isLoading={false}
      todoList={[]}
      isConnected
      setInputValue={() => {}}
      missingApiKeys={NO_MISSING_KEYS}
      handleTimelineToolConfirmation={() => {}}
    />
  )
}

const shownMessages = () => screen.queryAllByText(/^message \d+$/).map(el => el.textContent)

describe('a restored timeline', () => {
  const restored = Array.from({ length: 200 }, (_, i) => message(i))

  test('shows its newest items first', () => {
    render(view(restored))
    const shown = shownMessages()
    expect(shown).toHaveLength(FIRST_ITEMS_SHOWN)
    expect(shown.at(-1)).toBe('message 199')
    expect(shown[0]).toBe(`message ${200 - FIRST_ITEMS_SHOWN}`)
    expect(parsed).toHaveLength(FIRST_ITEMS_SHOWN)
  })

  test('older items come in on request, a step at a time, without parsing the shown ones again', () => {
    render(view(restored))
    parsed.length = 0
    fireEvent.click(screen.getByRole('button', { name: `Show earlier messages (${200 - FIRST_ITEMS_SHOWN} more)` }))
    expect(shownMessages()).toHaveLength(FIRST_ITEMS_SHOWN + MORE_ITEMS_STEP)
    expect(parsed).toHaveLength(MORE_ITEMS_STEP)
  })

  test('scrolling to the top of what is shown brings in the next items', () => {
    let onIntersect: IntersectionObserverCallback = () => {}
    vi.stubGlobal('IntersectionObserver', class {
      constructor(cb: IntersectionObserverCallback) { onIntersect = cb }
      observe() {}
      disconnect() {}
    })
    render(view(restored))
    act(() => onIntersect([{ isIntersecting: true } as IntersectionObserverEntry], {} as IntersectionObserver))
    expect(shownMessages()).toHaveLength(FIRST_ITEMS_SHOWN + MORE_ITEMS_STEP)
  })

  test('items appended later join the bottom; the window keeps its top', () => {
    const { rerender } = render(view(restored))
    rerender(view([...restored, message(200), message(201)]))
    const shown = shownMessages()
    expect(shown[0]).toBe(`message ${200 - FIRST_ITEMS_SHOWN}`)
    expect(shown.at(-1)).toBe('message 201')
  })

  test('another restore shows its own newest items first', () => {
    const { rerender } = render(view(restored))
    fireEvent.click(screen.getByRole('button', { name: /Show earlier messages/ }))
    const next = Array.from({ length: 100 }, (_, i) => message(1000 + i))
    rerender(view(next, 2))
    expect(shownMessages()).toHaveLength(FIRST_ITEMS_SHOWN)
    expect(shownMessages().at(-1)).toBe('message 1099')
  })
})

describe('a long live chat (one that mounted empty and streams past the cap)', () => {
  const LIVE_CAP = 400

  /** The timeline after `total` appends to a buffer of LIVE_CAP live items, with every evicted item kept earlier. */
  function streamed(total: number, loadEarlier: (n: number) => ChatItem[]) {
    const evicted = Math.max(0, total - LIVE_CAP)
    const items = Array.from({ length: total - evicted }, (_, i) => message(evicted + i))
    return (
      <ChatArea
        messagesContainerRef={createRef<HTMLDivElement>()}
        messagesEndRef={createRef<HTMLDivElement>()}
        checkIfAtBottom={() => true}
        chatItems={items}
        groupedChatItems={groupChatItems(items)}
        history={{ generation: 0, earlierCount: evicted, droppedCount: 0, loadEarlier }}
        isLoading
        todoList={[]}
        isConnected
        setInputValue={() => {}}
        missingApiKeys={NO_MISSING_KEYS}
        handleTimelineToolConfirmation={() => {}}
      />
    )
  }

  test('appends grow the window up to its limit, then its top follows the newest; the earlier store is never read', () => {
    const reads: number[] = []
    // A new function per flush, as the buffer hands out.
    const reader = () => (n: number) => { reads.push(n); return Array.from({ length: n }, (_, i) => message(-1 - i)) }
    const { rerender } = render(streamed(0, reader()))
    rerender(streamed(40, reader()))
    expect(shownMessages()).toHaveLength(40)
    expect(shownMessages()[0]).toBe('message 0')

    for (const total of [MAX_ITEMS_SHOWN + 5, LIVE_CAP, LIVE_CAP + 500, 3 * LIVE_CAP, 12 * LIVE_CAP]) {
      parsed.length = 0
      rerender(streamed(total, reader()))
      const shown = shownMessages()
      expect(shown, `after ${total}`).toHaveLength(MAX_ITEMS_SHOWN)
      expect(shown.at(-1)).toBe(`message ${total - 1}`)
      expect(shown[0]).toBe(`message ${total - MAX_ITEMS_SHOWN}`)
      // A frame parses only the messages it brought into the window, never the whole window again.
      expect(parsed.length).toBeLessThanOrEqual(MAX_ITEMS_SHOWN)
    }
    expect(reads).toEqual([])
    expect(screen.getByText(/^Show earlier messages/)).toHaveTextContent(
      `${(12 * LIVE_CAP - MAX_ITEMS_SHOWN).toLocaleString()} more`)
  })

  test('items loaded with "Show earlier" stay while the stream goes on, and reads stay what was asked for', () => {
    const reads: number[] = []
    const reader = () => (n: number) => { reads.push(n); return Array.from({ length: n }, (_, i) => message(-1 - i)) }
    let total = 3 * LIVE_CAP
    const { rerender } = render(streamed(0, reader()))
    rerender(streamed(total, reader()))
    const clicks = Math.ceil((LIVE_CAP - MAX_ITEMS_SHOWN) / MORE_ITEMS_STEP) + 2
    for (let i = 0; i < clicks; i++) fireEvent.click(screen.getByText(/^Show earlier messages/))
    const asked = MAX_ITEMS_SHOWN + clicks * MORE_ITEMS_STEP
    const fromEarlier = asked - LIVE_CAP
    const shownAll = () => screen.queryAllByText(/^message -?\d+$/)
    expect(shownMessages()).toHaveLength(LIVE_CAP)
    expect(shownAll()).toHaveLength(asked)
    expect(reads.at(-1)).toBe(fromEarlier)

    for (let frame = 0; frame < 5; frame++) {
      total += 200
      rerender(streamed(total, reader()))
      expect(shownAll()).toHaveLength(asked)
      expect(shownMessages().at(-1)).toBe(`message ${total - 1}`)
      expect(reads.at(-1)).toBe(fromEarlier)
    }
    expect(Math.max(...reads)).toBe(fromEarlier)
  })
})

describe('Markdown and cards on a streaming update', () => {
  test('only the message whose text changed is parsed again', () => {
    const items = [message(1), message(2), message(3)]
    const { rerender } = render(view(items, 0))
    expect(parsed).toEqual(['message 1', 'message 2', 'message 3'])

    parsed.length = 0
    rerender(view([items[0], items[1], { ...items[2], error: 'shown below the text' }], 0))
    expect(parsed).toEqual([])

    rerender(view([items[0], items[1], message(3, 'message 3, edited'), message(4)], 0))
    expect(parsed).toEqual(['message 3, edited', 'message 4'])
  })

  test('a chunk on one tool card re-renders that card alone', () => {
    const items = [message(1), tool('t1'), tool('t2'), tool('t3', { status: 'running', output_chunks: ['a'] })]
    const { rerender } = render(view(items, 0))
    expect(Object.fromEntries(cardRenders)).toEqual({ t1: 1, t2: 1, t3: 1 })

    rerender(view([items[0], items[1], items[2], { ...items[3] as ToolExecutionItem, output_chunks: ['ab'] }], 0))
    expect(Object.fromEntries(cardRenders)).toEqual({ t1: 1, t2: 1, t3: 2 })
  })
})

describe('tool output', () => {
  test('a tool card starts collapsed: its output renders only once it is opened', () => {
    render(view([tool('t1', { output_chunks: ['HTTP/1.1 200 OK'] })], 0))
    expect(screen.queryByText('HTTP/1.1 200 OK')).toBeNull()
    fireEvent.click(screen.getByText('execute_curl'))
    expect(screen.getByText('HTTP/1.1 200 OK')).toBeTruthy()
  })

  test("a wave's tools start collapsed too", () => {
    const wave: PlanWaveItem = {
      type: 'plan_wave', id: 'w1', timestamp: new Date(0), wave_id: 'wave-1', plan_rationale: 'probe', tool_count: 1,
      status: 'success', tools: [tool('t1', { output_chunks: ['220 FTP ready'] })],
    }
    render(view([wave], 0))
    fireEvent.click(screen.getByText('probe'))
    expect(screen.getByText('execute_curl')).toBeTruthy()
    expect(screen.queryByText('220 FTP ready')).toBeNull()
  })
})
