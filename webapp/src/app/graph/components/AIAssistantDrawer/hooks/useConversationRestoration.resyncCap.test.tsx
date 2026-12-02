/**
 * A socket-connect resync of a session longer than the timeline's cap folds the stored timeline back
 * in once: the timeline is rebuilt from every kept item, so the items past the cap are not evicted a
 * second time into an earlier store that already holds them ("Show earlier messages" listed them
 * twice, and each resync added another copy).
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useConversationRestoration.resyncCap.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { DEFAULT_STREAM_CAP, StreamRing } from '@/lib/streamBuffer'
import type { ConversationWithMessages } from '@/hooks/useConversations'
import type { ChatItem, Message } from '../types'
import { chatTimelineWrites } from './useChatState'
import { timelineItemKey } from './timelineReconcile'
import { useConversationRestoration } from './useConversationRestoration'

const STORED = DEFAULT_STREAM_CAP + 100

const conv = { id: 'c1', sessionId: 's1', currentPhase: 'informational', iterationCount: 1, agentRunning: true }
const stored = Array.from({ length: STORED }, (_, i) => ({
  id: `row-${i}`, type: 'user_message', data: { content: `stored ${i}` },
  createdAt: new Date(1_700_000_000_000 + i * 1000).toISOString(),
}))

function mount() {
  const ring = new StreamRing<ChatItem>()
  const writes = chatTimelineWrites(ring)
  const deps = {
    loadConversation: vi.fn(async () => ({ ...conv, messages: stored }) as unknown as ConversationWithMessages),
    deleteConversation: vi.fn(async () => true),
    fetchConversations: vi.fn(async () => []),
    onSwitchSession: vi.fn(),
    onRefetchGraph: vi.fn(),
    projectId: 'p1',
    userId: 'u1',
    setChatItems: writes.setChatItems,
    rebuildChatItems: writes.rebuildChatItems,
    setCurrentPhase: vi.fn(), setAttackPathType: vi.fn(), setIterationCount: vi.fn(), setIsLoading: vi.fn(),
    setIsStopped: vi.fn(), setIsStopping: vi.fn(), setTodoList: vi.fn(),
    isRestoringConversation: { current: false }, shouldAutoScroll: { current: false },
    setAwaitingApproval: vi.fn(), setApprovalRequest: vi.fn(), setAwaitingQuestion: vi.fn(), setQuestionRequest: vi.fn(),
    setAwaitingToolConfirmation: vi.fn(), setToolConfirmationRequest: vi.fn(),
    awaitingApprovalRef: { current: false }, awaitingQuestionRef: { current: false }, awaitingToolConfirmationRef: { current: false },
    pendingApprovalToolId: { current: null as string | null }, pendingApprovalWaveId: { current: null as string | null },
    setActiveSkill: vi.fn(),
    updateConvMeta: vi.fn(async () => {}),
    handleNewChat: vi.fn(),
  }
  const hook = renderHook(() => useConversationRestoration(deps))
  return { ring, writes, hook }
}

const keys = (items: ChatItem[]) => items.map(timelineItemKey)

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ fireteams: [] }), { status: 200 })))
})
afterEach(() => { vi.unstubAllGlobals() })

describe('a resync of a session longer than the cap', () => {
  test('keeps one copy of every item, the live event included, however often it runs', async () => {
    const { ring, writes, hook } = mount()
    await act(async () => { await hook.result.current.handleSelectConversation(conv as never) })
    expect(ring.retained()).toHaveLength(STORED)
    expect(ring.earlierCount).toBe(STORED - DEFAULT_STREAM_CAP)

    // An event the socket delivered before the stored timeline caught up with it.
    const live: Message = { type: 'message', id: 'live-1', role: 'assistant', content: 'streamed meanwhile', timestamp: new Date() }
    writes.timeline.append(live)

    for (let i = 0; i < 2; i++) {
      await act(async () => {
        await hook.result.current.resyncActiveConversation('s1', { agentRunning: true, clientRunning: true })
      })
      const all = ring.retained()
      expect(new Set(keys(all)).size).toBe(all.length)
      expect(all).toHaveLength(STORED + 1)
      expect(ring.earlierCount).toBe(STORED + 1 - DEFAULT_STREAM_CAP)
      expect(ring.droppedCount).toBe(0)
      expect(all.at(-1)).toBe(live)
      expect((all[0] as Message).content).toBe('stored 0')
    }
  })
})
