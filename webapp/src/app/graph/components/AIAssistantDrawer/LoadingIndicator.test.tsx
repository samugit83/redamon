/**
 * DRAWER-1: the rotating status word and the eye's heartbeat live in a leaf shown only while a run
 * is going. At the drawer's top, the word's 2.5 s interval re-rendered the whole chat, closed or
 * not, 24 times a minute.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/LoadingIndicator.test.tsx
 */
import React, { createRef } from 'react'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, act } from '@testing-library/react'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ChatArea } from './ChatArea'
import { LOADING_STATUS_WORDS } from './hooks/useLoadingWord'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

function chat(props: Partial<React.ComponentProps<typeof ChatArea>>) {
  return (
    <ChatArea
      messagesContainerRef={createRef<HTMLDivElement>()}
      messagesEndRef={createRef<HTMLDivElement>()}
      checkIfAtBottom={() => true}
      chatItems={[]}
      groupedChatItems={[]}
      isLoading={false}
      todoList={[]}
      isConnected
      setInputValue={() => {}}
      missingApiKeys={new Set()}
      handleTimelineToolConfirmation={() => {}}
      {...props}
    />
  )
}

const shownWord = () => LOADING_STATUS_WORDS.find((w) => screen.queryByText(w))

describe('the loading word is a leaf (DRAWER-1)', () => {
  test('an idle chat runs no timer: nothing re-renders it while nothing happens', () => {
    vi.useFakeTimers()
    render(chat({ isLoading: false }))
    expect(vi.getTimerCount()).toBe(0)
    expect(shownWord()).toBeUndefined()
  })

  test('while a run goes, the word rotates every 2.5 s on its own', () => {
    vi.useFakeTimers()
    const random = vi.spyOn(Math, 'random')
    random.mockReturnValueOnce(0) // the first word
    render(chat({ isLoading: true }))
    expect(shownWord()).toBe(LOADING_STATUS_WORDS[0])
    random.mockReturnValue(0.5)
    act(() => { vi.advanceTimersByTime(2500) })
    expect(shownWord()).toBe(LOADING_STATUS_WORDS[Math.floor(0.5 * LOADING_STATUS_WORDS.length)])
  })

  test('the run ends: the leaf and its timers go', () => {
    vi.useFakeTimers()
    const { rerender } = render(chat({ isLoading: true }))
    expect(vi.getTimerCount()).toBeGreaterThan(0)
    rerender(chat({ isLoading: false }))
    expect(vi.getTimerCount()).toBe(0)
  })

  test('the drawer no longer runs the word itself', () => {
    const src = readFileSync(join(__dirname, 'AIAssistantDrawer.tsx'), 'utf8')
    expect(src).not.toContain('useLoadingWord')
  })
})
