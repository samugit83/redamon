/**
 * A message sent while the drawer's restore is still reading (W1 review, finding 6). The restore runs
 * when the drawer first opens; a person who types at once binds the session on screen (its conversation
 * row, the saved session) and starts a run on it. The restore answering afterwards must not switch the
 * chat and the socket to the saved session, or the run streams into a session no longer on screen.
 *
 * A socket-connect resync is not a restore: a guidance sent while it reads keeps its answer.
 *
 * The two hooks are wired as AIAssistantDrawer wires them: the restoration's cancelPendingRestore is
 * the send handlers' cancelPendingRestore.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useConversationRestoration.sendCancels.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useConversationRestoration } from './useConversationRestoration'
import { useSendHandlers } from './useSendHandlers'
import { saveProjectSession, getProjectSession } from '../sessionMemory'
import type { Conversation, ConversationWithMessages } from '@/hooks/useConversations'

const row = (id: string, over: Partial<Conversation> = {}): Conversation => ({
  id, sessionId: `s-${id}`, title: id, status: 'active', agentRunning: false, currentPhase: 'informational',
  iterationCount: 0, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z', ...over,
})
const full = (c: Conversation): ConversationWithMessages => ({
  ...c, messages: [{ id: `m-${c.id}`, sequenceNum: 0, type: 'user_message', data: { content: `from ${c.id}` }, createdAt: '2026-11-13T12:00:01Z' }],
})

function deferred<T>() {
  let resolve!: (v: T) => void
  const promise = new Promise<T>((r) => { resolve = r })
  return { promise, resolve }
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ fireteams: [] }), { status: 200 })))
})
afterEach(() => {
  vi.unstubAllGlobals()
  window.localStorage.clear()
})

/** Both hooks, as the drawer composes them, on the fresh session `s-fresh` the page opened. */
function harness(opts: { list: Promise<Conversation[]>; load: (id: string) => Promise<ConversationWithMessages | null>; isLoading?: boolean }) {
  const spies = {
    onSwitchSession: vi.fn(),
    sendQuery: vi.fn(),
    sendGuidance: vi.fn(),
    setChatItems: vi.fn(),
    rebuildChatItems: vi.fn(),
    loadConversation: vi.fn(opts.load),
    createConversation: vi.fn(async (sessionId: string) => row('fresh', { sessionId })),
  }
  const restorationDeps = {
    loadConversation: spies.loadConversation,
    deleteConversation: vi.fn(async () => true),
    fetchConversations: vi.fn(() => opts.list),
    onSwitchSession: spies.onSwitchSession,
    projectId: 'p1',
    userId: 'u1',
    setChatItems: spies.setChatItems,
    rebuildChatItems: spies.rebuildChatItems,
    setCurrentPhase: vi.fn(), setAttackPathType: vi.fn(), setIterationCount: vi.fn(), setIsLoading: vi.fn(),
    setIsStopped: vi.fn(), setTodoList: vi.fn(),
    isRestoringConversation: { current: false }, shouldAutoScroll: { current: false },
    setAwaitingApproval: vi.fn(), setApprovalRequest: vi.fn(), setAwaitingQuestion: vi.fn(), setQuestionRequest: vi.fn(),
    setAwaitingToolConfirmation: vi.fn(), setToolConfirmationRequest: vi.fn(),
    awaitingApprovalRef: { current: false }, awaitingQuestionRef: { current: false }, awaitingToolConfirmationRef: { current: false },
    pendingApprovalToolId: { current: null as string | null }, pendingApprovalWaveId: { current: null as string | null },
    setActiveSkill: vi.fn(),
    updateConvMeta: vi.fn(async () => {}),
    handleNewChat: vi.fn(),
  }
  const hook = renderHook(() => {
    const restoration = useConversationRestoration(restorationDeps)
    const sendDeps: Record<string, unknown> = {
      inputValue: 'scan the login form', isLoading: !!opts.isLoading, chatItems: [], activeSkill: null,
      awaitingApproval: false, awaitingQuestion: false, awaitingToolConfirmation: false,
      conversationId: restoration.conversationId, setConversationId: restoration.setConversationId,
      projectId: 'p1', userId: 'u1', sessionId: 's-fresh',
      createConversation: spies.createConversation,
      saveMessage: vi.fn(), updateConvMeta: vi.fn(async () => {}),
      sendQuery: spies.sendQuery, sendGuidance: spies.sendGuidance, setChatItems: vi.fn(),
      cancelPendingRestore: restoration.cancelPendingRestore,
    }
    const send = useSendHandlers(new Proxy(sendDeps, {
      get: (target, key: string) => {
        if (!(key in target)) target[key] = key.endsWith('Ref') || key.startsWith('isProcessing') || key.startsWith('pending') || key === 'answerUndo'
          ? { current: null }
          : vi.fn()
        return target[key]
      },
    }) as unknown as Parameters<typeof useSendHandlers>[0])
    return { restoration, send }
  })
  return { ...hook, spies }
}

describe('a message sent while the restore reads (W1 review, finding 6)', () => {
  test('sent before the list answers: the saved session is never opened; the run stays on the session on screen', async () => {
    saveProjectSession('p1', 'a')
    const list = deferred<Conversation[]>()
    const { result, spies } = harness({ list: list.promise, load: async (id) => full(row(id)) })

    let restoring!: Promise<void>
    act(() => { restoring = result.current.restoration.restoreForProject({ atMount: true }) })
    await act(async () => { await result.current.send.handleSend() })
    expect(spies.sendQuery).toHaveBeenCalledWith('scan the login form', 'scan the login form')

    await act(async () => { list.resolve([row('a')]); await restoring })
    expect(spies.loadConversation).not.toHaveBeenCalled()
    expect(spies.onSwitchSession).not.toHaveBeenCalled()
    expect(result.current.restoration.conversationId).toBe('fresh')
    expect(getProjectSession('p1')).toBe('fresh')
  })

  test('sent while the saved conversation loads: its answer changes nothing', async () => {
    saveProjectSession('p1', 'a')
    const load = deferred<ConversationWithMessages | null>()
    const { result, spies } = harness({ list: Promise.resolve([row('a')]), load: () => load.promise })

    let restoring!: Promise<void>
    act(() => { restoring = result.current.restoration.restoreForProject({ atMount: true }) })
    await act(async () => { await Promise.resolve() })
    expect(spies.loadConversation).toHaveBeenCalledWith('a')

    await act(async () => { await result.current.send.handleSend() })
    await act(async () => { load.resolve(full(row('a'))); await restoring })
    expect(spies.onSwitchSession).not.toHaveBeenCalled()
    expect(spies.setChatItems).not.toHaveBeenCalled()
    expect(spies.rebuildChatItems).not.toHaveBeenCalled()
    expect(result.current.restoration.conversationId).toBe('fresh')
  })

  test('with no restore reading, a guidance leaves a socket-connect resync its answer', async () => {
    const load = deferred<ConversationWithMessages | null>()
    const { result, spies } = harness({ list: Promise.resolve([]), load: () => load.promise, isLoading: true })
    act(() => { result.current.restoration.setConversationId('a') })

    let resync!: Promise<void>
    act(() => { resync = result.current.restoration.resyncActiveConversation('s-a', { agentRunning: true, clientRunning: true }) })
    await act(async () => { await result.current.send.handleSend() })
    expect(spies.sendGuidance).toHaveBeenCalledWith('scan the login form')

    await act(async () => { load.resolve(full(row('a', { agentRunning: true }))); await resync })
    expect(spies.rebuildChatItems).toHaveBeenCalled()
  })
})
