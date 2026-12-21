/**
 * useSessionChangeReset clears the drawer on a session change no restore made, and never on the
 * session it mounts with: that reset cancelled a chat handed over at mount (a `?chat=` link, the
 * agent tab's `?session=` link), which then opened a new chat instead of the linked one.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useSessionChangeReset.test.tsx
 */
import { StrictMode, useState, type ReactNode } from 'react'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, act, waitFor, cleanup } from '@testing-library/react'
import { useSessionChangeReset } from './useSessionChangeReset'
import { useConversationRestoration } from './useConversationRestoration'
import type { PendingChatOpen } from '../types'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const strict = ({ children }: { children: ReactNode }) => <StrictMode>{children}</StrictMode>

describe('useSessionChangeReset', () => {
  test('the session it mounts with clears nothing, in StrictMode too', () => {
    const reset = vi.fn()
    const flag = { current: false }
    renderHook(() => useSessionChangeReset('s-1', flag, reset), { wrapper: strict })
    expect(reset).not.toHaveBeenCalled()
  })

  test('the first id, when it mounts before the page made one, clears nothing', () => {
    const reset = vi.fn()
    const flag = { current: false }
    const { rerender } = renderHook(({ id }) => useSessionChangeReset(id, flag, reset), { initialProps: { id: '' } })
    rerender({ id: 's-1' })
    expect(reset).not.toHaveBeenCalled()
  })

  test('a later change clears the drawer; the change a restore makes does not, once', () => {
    const reset = vi.fn()
    const flag = { current: false }
    const { rerender } = renderHook(({ id }) => useSessionChangeReset(id, flag, reset), { initialProps: { id: 's-1' } })
    rerender({ id: 's-2' })
    expect(reset).toHaveBeenCalledOnce()
    flag.current = true
    rerender({ id: 's-3' })
    expect(reset).toHaveBeenCalledOnce()
    expect(flag.current).toBe(false)
    rerender({ id: 's-4' })
    expect(reset).toHaveBeenCalledTimes(2)
  })
})

const mine = { id: 'c1', sessionId: 's-linked', currentPhase: 'informational', iterationCount: 3, agentRunning: false, access: { mine: true } }

function deps(over: Record<string, unknown>) {
  return {
    loadConversation: vi.fn(async () => ({ ...mine, messages: [] })),
    deleteConversation: vi.fn(async () => {}),
    fetchConversations: vi.fn(async () => [mine]),
    onRefetchGraph: vi.fn(),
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
    shouldAutoScroll: { current: false },
    setAwaitingApproval: vi.fn(),
    setApprovalRequest: vi.fn(),
    setAwaitingQuestion: vi.fn(),
    setQuestionRequest: vi.fn(),
    setAwaitingToolConfirmation: vi.fn(),
    setToolConfirmationRequest: vi.fn(),
    awaitingApprovalRef: { current: false },
    awaitingQuestionRef: { current: false },
    awaitingToolConfirmationRef: { current: false },
    pendingApprovalToolId: { current: null },
    pendingApprovalWaveId: { current: null },
    setActiveSkill: vi.fn(),
    updateConvMeta: vi.fn(async () => {}),
    handleNewChat: vi.fn(),
    notifyError: vi.fn(),
    onPendingChatOpenConsumed: vi.fn(),
    ...over,
  } as any
}

describe('a chat handed over at mount, beside the session reset (as the drawer wires them)', () => {
  test('the linked chat opens: the mount does not cancel it', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false })))
    const pending: PendingChatOpen = { token: 7, sessionId: 's-linked' }
    const reset = vi.fn()
    const flag = { current: false }
    const d = deps({ isRestoringConversation: flag })
    const { result } = renderHook(() => {
      const [sessionId, setSessionId] = useState('s-fresh')
      const restoration = useConversationRestoration({ ...d, onSwitchSession: setSessionId, pendingChatOpen: pending })
      useSessionChangeReset(sessionId, flag, reset)
      return { sessionId, restoration }
    }, { wrapper: strict })
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalled())
    await act(async () => {})
    expect(d.loadConversation).toHaveBeenCalledWith('c1')
    expect(result.current.sessionId).toBe('s-linked')
    expect(reset).not.toHaveBeenCalled()
    expect(d.notifyError).not.toHaveBeenCalled()
  })
})
