/**
 * "Use here" on a session another tab of the person's held (the full-screen tab): the chat on screen is
 * read again in full on the session it already has. Its prompts come from that read (one answered in
 * the other tab is gone, one asked there is armed), the socket's session does not move, and the flag
 * a restore sets for its own session change is not left set, or the next real change ("Ask agent")
 * would keep the old timeline on screen.
 *
 * Run: npx vitest run src/app/graph/components/AIAssistantDrawer/hooks/useConversationRestoration.reopen.test.tsx
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { renderHook, act, waitFor } from '@testing-library/react'
import { useConversationRestoration } from './useConversationRestoration'

const mine = { id: 'c1', sessionId: 's-mine', currentPhase: 'informational', iterationCount: 1, agentRunning: false, access: { mine: true } }

function deps() {
  return {
    loadConversation: vi.fn(async () => ({ ...mine, messages: [] })),
    deleteConversation: vi.fn(async () => {}),
    fetchConversations: vi.fn(async () => [mine]),
    onSwitchSession: vi.fn(),
    projectId: 'p1',
    userId: 'u1',
    setChatItems: vi.fn(),
    rebuildChatItems: vi.fn(),
    setCurrentPhase: vi.fn(),
    setAttackPathType: vi.fn(),
    setIterationCount: vi.fn(),
    setIsLoading: vi.fn(),
    setIsStopped: vi.fn(),
    setTodoList: vi.fn(),
    isRestoringConversation: { current: false },
    shouldAutoScroll: { current: false },
    setAwaitingApproval: vi.fn(),
    setApprovalRequest: vi.fn(),
    setAwaitingQuestion: vi.fn(),
    setQuestionRequest: vi.fn(),
    setAwaitingToolConfirmation: vi.fn(),
    setToolConfirmationRequest: vi.fn(),
    awaitingApprovalRef: { current: true },
    awaitingQuestionRef: { current: false },
    awaitingToolConfirmationRef: { current: false },
    pendingApprovalToolId: { current: null },
    pendingApprovalWaveId: { current: null },
    setActiveSkill: vi.fn(),
    updateConvMeta: vi.fn(async () => {}),
    handleNewChat: vi.fn(),
    notifyError: vi.fn(),
  } as any
}

beforeEach(() => { vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false }))) })

describe('reopenOnScreen', () => {
  test('reads the chat on screen again, clears a prompt answered elsewhere, and leaves no restore flag', async () => {
    const d = deps()
    const { result } = renderHook(() => useConversationRestoration(d))
    act(() => result.current.setConversationId('c1'))

    await act(async () => { await result.current.reopenOnScreen('s-mine') })

    expect(d.loadConversation).toHaveBeenCalledWith('c1')
    expect(d.setAwaitingApproval).toHaveBeenCalledWith(false)
    expect(d.awaitingApprovalRef.current).toBe(false)
    expect(d.onSwitchSession).toHaveBeenCalledWith('s-mine')
    expect(d.isRestoringConversation.current).toBe(false)
  })

  test('with no saved chat on screen (a new one) there is nothing to read', async () => {
    const d = deps()
    const { result } = renderHook(() => useConversationRestoration(d))
    await act(async () => { await result.current.reopenOnScreen('s-new') })
    expect(d.loadConversation).not.toHaveBeenCalled()
  })

  test('a restore started meanwhile keeps its flag', async () => {
    const d = deps()
    let release: () => void = () => {}
    d.loadConversation = vi.fn(() => new Promise((resolve) => { release = () => resolve({ ...mine, messages: [] }) }))
    const { result } = renderHook(() => useConversationRestoration(d))
    act(() => result.current.setConversationId('c1'))

    let reopening: Promise<void> = Promise.resolve()
    act(() => { reopening = result.current.reopenOnScreen('s-mine') })
    await waitFor(() => expect(d.loadConversation).toHaveBeenCalledTimes(1))
    // Another restore takes over (a history click): the reopen's answer is dropped, and the flag that
    // restore sets for its own session change is not cleared under it.
    act(() => { result.current.cancelRestore() })
    d.isRestoringConversation.current = true
    release()
    await act(async () => { await reopening })
    expect(d.isRestoringConversation.current).toBe(true)
  })
})
