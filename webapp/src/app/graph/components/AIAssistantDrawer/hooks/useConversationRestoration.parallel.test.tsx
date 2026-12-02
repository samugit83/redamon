/**
 * Opening a session (P1-12, browser side; DRAWER-5): the conversation, its Fireteams and its chat
 * skill are read together, at the click, and applied in one go; each restore takes a token, so the
 * answer of a click that was overtaken (another click, the project's restore, a session change) is
 * dropped instead of moving the socket to the wrong session.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useConversationRestoration.parallel.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useConversationRestoration } from './useConversationRestoration'
import type { Conversation, ConversationWithMessages } from '@/hooks/useConversations'

const row = (id: string, over: Partial<Conversation> = {}): Conversation => ({
  id, sessionId: `s-${id}`, title: id, status: 'active', agentRunning: false, currentPhase: 'informational',
  iterationCount: 0, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z', ...over,
})
const message = (text: string) => ({ id: `m-${text}`, sequenceNum: 0, type: 'user_message', data: { content: text }, createdAt: '2026-11-13T12:00:01Z' })
const full = (c: Conversation, text: string): ConversationWithMessages => ({ ...c, messages: [message(text)] })

/** A promise the test settles when it wants. */
function deferred<T>() {
  let resolve!: (v: T) => void
  const promise = new Promise<T>((r) => { resolve = r })
  return { promise, resolve }
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })
let fetchAnswers: Map<string, ReturnType<typeof deferred<Response>>>
const pending = (url: string) => {
  const d = deferred<Response>()
  fetchAnswers.set(url, d)
  return d
}

beforeEach(() => {
  fetchAnswers = new Map()
  vi.stubGlobal('fetch', vi.fn((url: string) => fetchAnswers.get(url)?.promise ?? Promise.resolve(json(200, { fireteams: [] }))))
})
afterEach(() => {
  vi.unstubAllGlobals()
  window.localStorage.clear()
})

function makeDeps(loads: Map<string, ReturnType<typeof deferred<ConversationWithMessages | null>>>) {
  const shown: { items: unknown[] } = { items: [] }
  return {
    shown,
    deps: {
      loadConversation: vi.fn((id: string) => loads.get(id)!.promise),
      deleteConversation: vi.fn(async () => true),
      fetchConversations: vi.fn(async () => [] as Conversation[]),
      onSwitchSession: vi.fn(),
      onRefetchGraph: vi.fn(),
      projectId: 'p1',
      userId: 'u1',
      setChatItems: vi.fn((v: unknown) => { shown.items = typeof v === 'function' ? (v as (p: unknown[]) => unknown[])([]) : v as unknown[] }),
      rebuildChatItems: vi.fn((fn: (items: never[]) => unknown[]) => { shown.items = fn([]) }),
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
      pendingApprovalToolId: { current: null as string | null },
      pendingApprovalWaveId: { current: null as string | null },
      setActiveSkill: vi.fn(),
      updateConvMeta: vi.fn(async () => {}),
      handleNewChat: vi.fn(),
    },
  }
}

const texts = (items: unknown[]) => items.map((i) => (i as { content?: string }).content)

describe('opening a session reads everything at the click (P1-12)', () => {
  test('the conversation, its Fireteams and its chat skill are asked together, before any answers', async () => {
    const a = row('a', { activeSkillId: 'sk1' })
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps } = makeDeps(loads)
    const fireteams = pending('/api/conversations/by-session/s-a/fireteams')
    const skill = pending('/api/users/u1/chat-skills/sk1')
    const { result } = renderHook(() => useConversationRestoration(deps))

    let done!: Promise<void>
    act(() => { done = result.current.handleSelectConversation(a) })
    // Nothing has answered yet, and all three are in flight.
    expect(deps.loadConversation).toHaveBeenCalledWith('a')
    expect(vi.mocked(fetch).mock.calls.map(([u]) => u)).toEqual([
      '/api/conversations/by-session/s-a/fireteams', '/api/users/u1/chat-skills/sk1',
    ])

    await act(async () => {
      skill.resolve(json(200, { id: 'sk1', name: 'Recon', category: 'recon', content: 'look around' }))
      fireteams.resolve(json(200, { fireteams: [] }))
      loads.get('a')!.resolve(full(a, 'hello'))
      await done
    })
    expect(deps.setActiveSkill).toHaveBeenCalledWith({ id: 'sk1', name: 'Recon', category: 'recon', content: 'look around' })
    expect(deps.onSwitchSession).toHaveBeenCalledWith('s-a')
  })

  test('a deleted chat skill is cleared from the conversation being opened, not the one on screen', async () => {
    const a = row('a', { activeSkillId: 'gone' })
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps } = makeDeps(loads)
    pending('/api/users/u1/chat-skills/gone').resolve(json(404, { error: 'Not found' }))
    const { result } = renderHook(() => useConversationRestoration(deps))
    await act(async () => {
      const done = result.current.handleSelectConversation(a)
      loads.get('a')!.resolve(full(a, 'hello'))
      await done
    })
    expect(deps.updateConvMeta).toHaveBeenCalledWith({ activeSkillId: '' }, 'a')
    expect(deps.setActiveSkill).toHaveBeenLastCalledWith(null)
  })
})

describe('a late restore answer is ignored (DRAWER-5)', () => {
  test('two clicks: the first answers last and changes nothing; the socket goes to the second', async () => {
    const a = row('a')
    const b = row('b')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()], ['b', deferred<ConversationWithMessages | null>()]])
    const { deps, shown } = makeDeps(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))

    let first!: Promise<void>
    let second!: Promise<void>
    act(() => { first = result.current.handleSelectConversation(a) })
    act(() => { second = result.current.handleSelectConversation(b) })
    await act(async () => { loads.get('b')!.resolve(full(b, 'from b')); await second })
    await act(async () => { loads.get('a')!.resolve(full(a, 'from a')); await first })

    expect(deps.onSwitchSession.mock.calls).toEqual([['s-b']])
    expect(texts(shown.items)).toEqual(['from b'])
    expect(result.current.conversationId).toBe('b')
  })

  test('a session changed meanwhile (a new chat, "Ask agent") drops the restore still reading', async () => {
    const a = row('a')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps } = makeDeps(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    let done!: Promise<void>
    act(() => { done = result.current.handleSelectConversation(a) })
    act(() => { result.current.cancelRestore() })
    await act(async () => { loads.get('a')!.resolve(full(a, 'from a')); await done })
    expect(deps.onSwitchSession).not.toHaveBeenCalled()
    expect(deps.setChatItems).not.toHaveBeenCalled()
  })

  test("a click while the project's last session is still being looked up wins over it", async () => {
    const { saveProjectSession } = await import('../sessionMemory')
    saveProjectSession('p1', 'a')
    const a = row('a')
    const b = row('b')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()], ['b', deferred<ConversationWithMessages | null>()]])
    const { deps } = makeDeps(loads)
    const list = deferred<Conversation[]>()
    deps.fetchConversations = vi.fn(() => list.promise)
    const { result } = renderHook(() => useConversationRestoration(deps))

    let restoring!: Promise<void>
    act(() => { restoring = result.current.restoreForProject() })
    let click!: Promise<void>
    act(() => { click = result.current.handleSelectConversation(b) })
    await act(async () => { loads.get('b')!.resolve(full(b, 'from b')); await click })
    await act(async () => { list.resolve([a, b]); await restoring })

    expect(deps.loadConversation).not.toHaveBeenCalledWith('a')
    expect(deps.onSwitchSession.mock.calls).toEqual([['s-b']])
    expect(deps.handleNewChat).not.toHaveBeenCalled()
  })

  test("a resync reading while a click opens another session leaves the click's timeline alone", async () => {
    const a = row('a', { agentRunning: true })
    const b = row('b')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()], ['b', deferred<ConversationWithMessages | null>()]])
    const { deps, shown } = makeDeps(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    act(() => { result.current.setConversationId('a') })

    let resync!: Promise<void>
    act(() => { resync = result.current.resyncActiveConversation('s-a', { agentRunning: true, clientRunning: true }) })
    let click!: Promise<void>
    act(() => { click = result.current.handleSelectConversation(b) })
    await act(async () => { loads.get('b')!.resolve(full(b, 'from b')); await click })
    await act(async () => { loads.get('a')!.resolve(full(a, 'from a')); await resync })

    expect(texts(shown.items)).toEqual(['from b'])
    expect(result.current.conversationId).toBe('b')
  })
})

describe("the socket's ticket is minted beside the restore's reads (P1-12 rest, R#2)", () => {
  function withTickets(loads: Map<string, ReturnType<typeof deferred<ConversationWithMessages | null>>>) {
    const made = makeDeps(loads)
    const dropped: string[] = []
    const primeTicket = vi.fn((conv: Conversation) => () => { dropped.push(conv.sessionId) })
    return { ...made, deps: { ...made.deps, primeTicket }, primeTicket, dropped }
  }

  test('the ticket request starts at the click, with the conversation read, before either answers', () => {
    const a = row('a')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps, primeTicket } = withTickets(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    act(() => { void result.current.handleSelectConversation(a) })
    expect(primeTicket).toHaveBeenCalledWith(a)
    expect(deps.loadConversation).toHaveBeenCalledWith('a')
    expect(deps.onSwitchSession).not.toHaveBeenCalled()
  })

  test("a superseded click's ticket is dropped; the session opened keeps its own", async () => {
    const a = row('a')
    const b = row('b')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()], ['b', deferred<ConversationWithMessages | null>()]])
    const { deps, dropped } = withTickets(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    let first!: Promise<void>
    let second!: Promise<void>
    act(() => { first = result.current.handleSelectConversation(a) })
    act(() => { second = result.current.handleSelectConversation(b) })
    await act(async () => { loads.get('b')!.resolve(full(b, 'from b')); await second })
    await act(async () => { loads.get('a')!.resolve(full(a, 'from a')); await first })
    expect(dropped).toEqual(['s-a'])
    expect(deps.onSwitchSession.mock.calls).toEqual([['s-b']])
  })

  test('a restore that opens nothing (the conversation could not be read) drops its ticket', async () => {
    const a = row('a')
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps, dropped } = withTickets(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    await act(async () => {
      const done = result.current.handleSelectConversation(a)
      loads.get('a')!.resolve(null)
      await done
    })
    expect(dropped).toEqual(['s-a'])
  })

  test("another person's session opens read-only on a fresh session: its ticket is dropped", async () => {
    const theirs = row('t', { access: { mine: false, readOnly: true, shared: true, by: 'Bob', authorDeleted: false } })
    const loads = new Map([['t', deferred<ConversationWithMessages | null>()]])
    const { deps, dropped } = withTickets(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    await act(async () => {
      const done = result.current.handleSelectConversation(theirs)
      loads.get('t')!.resolve(full(theirs, 'theirs'))
      await done
    })
    expect(dropped).toEqual(['s-t'])
    expect(deps.onSwitchSession).not.toHaveBeenCalled()
  })

  test('a resync stays on its socket: no ticket is minted for it', async () => {
    const a = row('a', { agentRunning: true })
    const loads = new Map([['a', deferred<ConversationWithMessages | null>()]])
    const { deps, primeTicket } = withTickets(loads)
    const { result } = renderHook(() => useConversationRestoration(deps))
    act(() => { result.current.setConversationId('a') })
    await act(async () => {
      const done = result.current.resyncActiveConversation('s-a', { agentRunning: true, clientRunning: true })
      loads.get('a')!.resolve(full(a, 'from a'))
      await done
    })
    expect(primeTicket).not.toHaveBeenCalled()
  })
})
