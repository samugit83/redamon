/**
 * "Open chat" from an agent finding, or a ?chat= link: the drawer receives
 * `pendingChatOpen {sessionId, token}` and opens that chat from the viewer's
 * OWN conversation list, once per token. Another person's session (a shared
 * chat the viewer may read), an unknown one, or a list that cannot be read is
 * a toast, never a chat opened on someone else's run; the request is consumed
 * either way.
 *
 * W1 review, finding 4: the list answers the newest 200 rows. A session it may have left out (the list
 * is at its limit) is read by itself (`&id=` / `&sessionId=`, the list narrowed to it) before the restore
 * starts a new chat or the open says "not one of your sessions"; a shorter list is the whole list.
 *
 * Run: npx vitest run src/app/graph/components/AIAssistantDrawer/hooks/useConversationRestoration.openChat.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act, waitFor } from '@testing-library/react'
import { ApiError } from '@/lib/apiError'
import { ownConversationFor, useConversationRestoration } from './useConversationRestoration'
import type { PendingChatOpen } from '../types'
import { saveProjectSession } from '../sessionMemory'

const mine = { id: 'c1', sessionId: 's-mine', currentPhase: 'informational', iterationCount: 1, agentRunning: false, access: { mine: true } }
const theirs = { id: 'c2', sessionId: 's-theirs', currentPhase: 'informational', iterationCount: 1, agentRunning: false, access: { mine: false, readOnly: true } }
const legacy = { id: 'c3', sessionId: 's-legacy', currentPhase: 'informational', iterationCount: 1, agentRunning: false }

function deps(list: unknown, over: Record<string, unknown> = {}) {
  return {
    loadConversation: vi.fn(async (id: string) => ({ ...[mine, theirs, legacy].find(c => c.id === id), messages: [] })),
    deleteConversation: vi.fn(async () => {}),
    fetchConversations: vi.fn(async () => list),
    onSwitchSession: vi.fn(),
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
    isRestoringConversation: { current: false },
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

beforeEach(() => { vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false }))) })

describe('the viewer\'s own conversation', () => {
  test('a chat is opened only when it is the viewer\'s own (a row without an access view is)', () => {
    expect(ownConversationFor([mine, theirs] as never, 's-mine')?.id).toBe('c1')
    expect(ownConversationFor([mine, theirs] as never, 's-theirs')).toBeUndefined()
    expect(ownConversationFor([legacy] as never, 's-legacy')?.id).toBe('c3')
    expect(ownConversationFor([mine] as never, 's-unknown')).toBeUndefined()
  })
})

describe('a pending chat open', () => {
  test('opens the viewer\'s own chat and is consumed', async () => {
    const d = deps([mine, theirs])
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-mine' } as PendingChatOpen }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.loadConversation).toHaveBeenCalledWith('c1')
    expect(d.onSwitchSession).toHaveBeenCalledWith('s-mine')
    expect(d.notifyError).not.toHaveBeenCalled()
  })

  test('another person\'s session is never opened: a toast, and the request is consumed', async () => {
    const d = deps([mine, theirs])
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-theirs' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.loadConversation).not.toHaveBeenCalled()
    expect(d.onSwitchSession).not.toHaveBeenCalled()
    expect(d.notifyError).toHaveBeenCalledWith('That chat is not one of your sessions in this project, or it was deleted.')
  })

  test('a list that cannot be read says why, and opens nothing', async () => {
    const d = deps(new ApiError({ reason: 'Failed to fetch conversations', status: 500, code: 'P1001' }))
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-mine' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.notifyError.mock.calls[0][0]).toMatch(/^Could not open the chat: Failed to fetch conversations/)
    expect(d.onSwitchSession).not.toHaveBeenCalled()
  })

  test('each request is handled once; a new token for the same chat opens it again', async () => {
    const d = deps([mine])
    const { rerender } = renderHook(({ p }) => useConversationRestoration({ ...d, pendingChatOpen: p }),
      { initialProps: { p: { token: 1, sessionId: 's-mine' } as PendingChatOpen | null } })
    await waitFor(() => expect(d.loadConversation).toHaveBeenCalledTimes(1))
    rerender({ p: { token: 1, sessionId: 's-mine' } })
    await act(async () => {})
    expect(d.loadConversation).toHaveBeenCalledTimes(1)
    rerender({ p: { token: 2, sessionId: 's-mine' } })
    await waitFor(() => expect(d.loadConversation).toHaveBeenCalledTimes(2))
  })

  test('no request, nothing read', async () => {
    const d = deps([mine])
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: null }))
    await act(async () => {})
    expect(d.fetchConversations).not.toHaveBeenCalled()
  })
})

describe('the list a restore looks in (W2-D: no list read for a session it holds)', () => {
  test('a chat link to a session the cached list holds asks the cache only', async () => {
    const d = deps([mine, theirs])
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-mine' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.fetchConversations.mock.calls).toEqual([[{ cached: true }]])
  })

  test('another person\'s session is in the list too: refused from the cache, nothing read again', async () => {
    const d = deps([mine, theirs])
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-theirs' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.fetchConversations.mock.calls).toEqual([[{ cached: true }]])
  })

  test('a saved session the cached list lacks is read afresh before a new chat is opened', async () => {
    saveProjectSession('p1', 'c1')
    const d = deps([theirs])
    d.fetchConversations = vi.fn(async (opts?: { cached?: boolean }) => (opts?.cached ? [theirs] : [mine, theirs]))
    const { result } = renderHook(() => useConversationRestoration(d))
    await act(() => result.current.restoreForProject())
    expect(d.fetchConversations.mock.calls).toEqual([[{ cached: true }], []])
    expect(d.onSwitchSession).toHaveBeenCalledWith('s-mine')
    expect(d.handleNewChat).not.toHaveBeenCalled()
    localStorage.clear()
  })
})

describe('a session older than the list\'s newest 200 (W1 review, finding 4)', () => {
  const recent = Array.from({ length: 200 }, (_, i) => ({ ...mine, id: `n${i}`, sessionId: `s-n${i}` }))
  const old = { ...mine, id: 'c-old', sessionId: 's-old' }
  const oldTheirs = { ...theirs, id: 'c-old-theirs', sessionId: 's-old-theirs' }
  const narrowed: Record<string, unknown[]> = {
    '/api/conversations?projectId=p1&id=c-old': [old],
    '/api/conversations?projectId=p1&sessionId=s-old': [old],
    '/api/conversations?projectId=p1&sessionId=s-old-theirs': [oldTheirs],
  }
  let asked: string[]
  beforeEach(() => {
    asked = []
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      asked.push(url)
      return url in narrowed ? new Response(JSON.stringify(narrowed[url]), { status: 200 }) : new Response('{}', { status: 404 })
    }))
  })
  afterEach(() => { localStorage.clear(); vi.unstubAllGlobals() })
  const loadAny = vi.fn(async (id: string) => ({ ...[old, oldTheirs].find(c => c.id === id), messages: [] }))

  test('the restore reads the saved session by itself and reopens it, instead of a new chat', async () => {
    saveProjectSession('p1', 'c-old')
    const d = deps(recent, { loadConversation: loadAny })
    const { result } = renderHook(() => useConversationRestoration(d))
    await act(() => result.current.restoreForProject())
    expect(asked).toContain('/api/conversations?projectId=p1&id=c-old')
    expect(d.onSwitchSession).toHaveBeenCalledWith('s-old')
    expect(d.handleNewChat).not.toHaveBeenCalled()
  })

  test('a list shorter than the limit is the whole list: an absent session is gone, nothing more is read', async () => {
    saveProjectSession('p1', 'c-old')
    const d = deps(recent.slice(0, 199), { loadConversation: loadAny })
    const { result } = renderHook(() => useConversationRestoration(d))
    await act(() => result.current.restoreForProject())
    expect(asked.filter(u => u.startsWith('/api/conversations?'))).toEqual([])
    expect(d.handleNewChat).toHaveBeenCalledOnce()
    expect(d.onSwitchSession).not.toHaveBeenCalled()
  })

  test('a chat link to an own session older than the list opens it', async () => {
    const d = deps(recent, { loadConversation: loadAny })
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-old' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(asked).toContain('/api/conversations?projectId=p1&sessionId=s-old')
    expect(d.onSwitchSession).toHaveBeenCalledWith('s-old')
    expect(d.notifyError).not.toHaveBeenCalled()
  })

  test('one to another person\'s older session is still refused', async () => {
    const d = deps(recent, { loadConversation: loadAny })
    renderHook(() => useConversationRestoration({ ...d, pendingChatOpen: { token: 1, sessionId: 's-old-theirs' } }))
    await waitFor(() => expect(d.onPendingChatOpenConsumed).toHaveBeenCalledOnce())
    expect(d.onSwitchSession).not.toHaveBeenCalled()
    expect(d.notifyError).toHaveBeenCalledWith('That chat is not one of your sessions in this project, or it was deleted.')
  })
})
