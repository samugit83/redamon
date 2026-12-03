/**
 * useConversations: every failure reaches the drawer with its cause (G-10, G-18, G-45).
 *
 * It threw fixed `Error('Failed to X')`s into an `error` state nothing read, so
 * a failed select, list or delete did nothing visible. Each failure is now an
 * ApiError (code + HTTP status) handed to onError, the list's own failure stays
 * in `error` for the history panel, a failed delete answers false so the chat
 * is kept, and a delete that left work behind hands its warnings over.
 *
 * Run: npx vitest run src/hooks/useConversations.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { ApiError } from '@/lib/apiError'
import { LIVE_ACTIVE_POLL_MS } from '@/lib/queryKeys'
import {
  agentStatusSummary, conversationKeys, HISTORY_POLL_MS, LIST_COUNT_POLL_MS, patchConversationRows, RUNNING_IDLE_POLL_MS,
  useConversationHistoryPoll, useConversationList, useConversationRunSync, useConversations, useRunningConversations,
  type Conversation,
} from './useConversations'
import { useChatPersistence } from './useChatPersistence'
import { useOwnChatSessions } from './useOwnChatSessions'

function queries() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return { client, wrapper }
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

let answer: (url: string, init?: RequestInit) => Response | Promise<Response>

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => answer(url, init)))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function setup() {
  const onError = vi.fn()
  const onDeleteWarnings = vi.fn()
  const hook = renderHook(() => useConversations('p1', 'u1', { onError, onDeleteWarnings }), queries())
  return { ...hook, onError, onDeleteWarnings }
}

describe('useConversations failures', () => {
  test('a failed list keeps its cause in `error` and answers the ApiError', async () => {
    answer = () => json(500, { error: 'Failed to fetch conversations', code: 'P1001' })
    const { result, onError } = setup()
    let out: unknown
    await act(async () => { out = await result.current.fetchConversations() })
    expect(out).toBeInstanceOf(ApiError)
    // The shared query hands its state to its readers on the next tick.
    await waitFor(() => expect(result.current.error).toBe('Failed to fetch conversations (P1001 · HTTP 500)'))
    expect(onError).toHaveBeenCalledWith('list', expect.objectContaining({ code: 'P1001', status: 500 }))
  })

  test('a later successful list clears the error', async () => {
    answer = () => json(503, { error: 'x' })
    const { result } = setup()
    await act(async () => { await result.current.fetchConversations() })
    await waitFor(() => expect(result.current.error).not.toBeNull())
    answer = () => json(200, [])
    await act(async () => { await result.current.fetchConversations() })
    await waitFor(() => expect(result.current.error).toBeNull())
  })

  test('a failed load hands the cause over and does not touch the list error', async () => {
    answer = () => json(404, { error: 'Conversation not found' })
    const { result, onError } = setup()
    let out: unknown = 'unset'
    await act(async () => { out = await result.current.loadConversation('c1') })
    expect(out).toBeNull()
    expect(onError).toHaveBeenCalledWith('load', expect.objectContaining({ message: 'Conversation not found (HTTP 404)' }))
    expect(result.current.error).toBeNull()
  })

  test('a failed delete answers false and keeps the row', async () => {
    answer = (url, init) => init?.method === 'DELETE'
      ? json(500, { error: 'Failed to delete conversation', code: 'P2024' })
      : json(200, [{ id: 'c1', sessionId: 's1' }])
    const { result, onError } = setup()
    await act(async () => { await result.current.fetchConversations() })
    await waitFor(() => expect(result.current.conversations).toHaveLength(1))
    let ok: boolean | undefined
    await act(async () => { ok = await result.current.deleteConversation('c1') })
    expect(ok).toBe(false)
    expect(result.current.conversations).toHaveLength(1)
    expect(onError).toHaveBeenCalledWith('delete', expect.objectContaining({ message: 'Failed to delete conversation (P2024 · HTTP 500)' }))
  })

  test('no answer at all is a network error', async () => {
    answer = () => { throw new TypeError('Failed to fetch') }
    const { result, onError } = setup()
    await act(async () => { await result.current.deleteConversation('c1') })
    expect(onError).toHaveBeenCalledWith('delete', expect.objectContaining({ code: 'network_error' }))
  })

  test('a delete with warnings succeeds and hands them over', async () => {
    const warnings = [{ step: 'agent_stop', code: 'agent_unreachable' }]
    answer = () => json(200, { success: true, warnings })
    const { result, onDeleteWarnings, onError } = setup()
    let ok: boolean | undefined
    await act(async () => { ok = await result.current.deleteConversation('c1') })
    expect(ok).toBe(true)
    expect(onDeleteWarnings).toHaveBeenCalledWith(warnings)
    expect(onError).not.toHaveBeenCalled()
  })

  test('a clean delete hands no warnings over', async () => {
    answer = () => json(200, { success: true })
    const { result, onDeleteWarnings } = setup()
    await act(async () => { await result.current.deleteConversation('c1') })
    expect(onDeleteWarnings).not.toHaveBeenCalled()
  })
})

const row = (id: string, over: Partial<Conversation> = {}): Conversation => ({
  id, sessionId: `s-${id}`, title: id, status: 'active', agentRunning: false, currentPhase: 'informational',
  iterationCount: 0, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z', ...over,
})
const listCalls = () => vi.mocked(fetch).mock.calls.map(([url]) => String(url)).filter(u => u.startsWith('/api/conversations?'))

describe('one conversations query for every reader (P1-9, CONV-1)', () => {
  test('two readers of the list mounted together send one request', async () => {
    answer = () => json(200, [row('c1')])
    const { wrapper } = queries()
    const { result } = renderHook(() => ({
      own: useOwnChatSessions('p1'),
      toolbar: useConversationList('p1'),
      drawer: useConversations('p1', 'u1'),
    }), { wrapper })
    await waitFor(() => expect(result.current.own('s-c1')).toBe(true))
    expect(result.current.toolbar.data).toEqual([row('c1')])
    expect(result.current.drawer.conversations).toEqual([row('c1')])
    expect(listCalls()).toEqual(['/api/conversations?projectId=p1'])
  })

  test("the drawer's reads land in the shared list: the other readers see them without a request of their own", async () => {
    answer = () => json(200, [row('c1')])
    const { wrapper } = queries()
    const { result } = renderHook(() => ({ own: useOwnChatSessions('p1'), drawer: useConversations('p1', 'u1') }), { wrapper })
    await waitFor(() => expect(result.current.own('s-c1')).toBe(true))
    answer = (_url, init) => (init?.method === 'POST' ? json(201, row('c2')) : json(200, [row('c1')]))
    await act(async () => { await result.current.drawer.createConversation('s-c2') })
    await waitFor(() => expect(result.current.own('s-c2')).toBe(true))
    expect(result.current.drawer.conversations.map(c => c.id)).toEqual(['c2', 'c1'])
    expect(listCalls()).toHaveLength(1)
  })

  test('the drawer alone reads nothing on mount: its list is read when the history or a restore asks', async () => {
    answer = () => json(200, [row('c1')])
    const { wrapper } = queries()
    const { result } = renderHook(() => useConversations('p1', 'u1'), { wrapper })
    await act(async () => {})
    expect(listCalls()).toEqual([])
    await act(async () => { await result.current.fetchConversations() })
    await waitFor(() => expect(result.current.conversations).toEqual([row('c1')]))
  })

  test('a project switch never shows the previous project\'s rows', async () => {
    answer = (url) => json(200, url.includes('projectId=p1') ? [row('c1')] : [row('c9')])
    const { wrapper } = queries()
    const hook = renderHook(({ pid }) => useConversations(pid, 'u1'), { wrapper, initialProps: { pid: 'p1' } })
    await act(async () => { await hook.result.current.fetchConversations() })
    await waitFor(() => expect(hook.result.current.conversations).toEqual([row('c1')]))
    hook.rerender({ pid: 'p2' })
    expect(hook.result.current.conversations).toEqual([])
  })
})

describe('the running rows (`?running=1`)', () => {
  const RUNNING = '/api/conversations?projectId=p1&running=1'

  test('polled on their own key (the Live class): every 5 s while a run goes, every 10 s once none does', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      answer = () => json(200, [row('c1', { agentRunning: true })])
      const { wrapper } = queries()
      const { result } = renderHook(() => ({ running: useRunningConversations('p1'), none: useRunningConversations(null) }), { wrapper })
      await waitFor(() => expect(result.current.running.data).toHaveLength(1))
      expect(listCalls()).toEqual([RUNNING])
      answer = () => json(200, [])
      await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS) })
      expect(listCalls()).toEqual([RUNNING, RUNNING])
      // Nothing runs now: the next read waits for the idle pace, a cheap read kept short so PAUSE ALL and
      // the closed drawer follow a run started elsewhere (master polled every 5 s).
      expect(RUNNING_IDLE_POLL_MS).toBe(10_000)
      await act(async () => { await vi.advanceTimersByTimeAsync(RUNNING_IDLE_POLL_MS - 1_000) })
      expect(listCalls()).toHaveLength(2)
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
      expect(listCalls()).toHaveLength(3)
      expect(result.current.none.data).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })

  test("the drawer's run-state patches never hold the poll back: a run started elsewhere shows within the pace", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      answer = (url) => json(200, url.includes('running=1') ? [row('c1', { agentRunning: true })] : [row('c1', { agentRunning: true }), row('c2')])
      const { client, wrapper } = queries()
      const { result } = renderHook(() => ({
        running: useRunningConversations('p1'),
        list: useConversationList('p1', { poll: true }),
      }), { wrapper })
      await waitFor(() => expect(result.current.running.data).toHaveLength(1))
      await waitFor(() => expect(result.current.list.data).toHaveLength(2))
      const runningReads = () => listCalls().filter(u => u.includes('running=1')).length
      const listReads = () => listCalls().filter(u => !u.includes('running=1')).length
      expect([runningReads(), listReads()]).toEqual([1, 1])
      // c2 starts in another tab; the drawer's own run (c1) reports a new iteration every 2 s.
      answer = (url) => json(200, url.includes('running=1')
        ? [row('c1', { agentRunning: true }), row('c2', { agentRunning: true })]
        : [row('c1', { agentRunning: true }), row('c2', { agentRunning: true }), row('c3')])
      for (let i = 1; i <= 3; i++) {
        await act(async () => { await vi.advanceTimersByTimeAsync(2_000) })
        act(() => patchConversationRows(client, 'p1', { id: 'c1' }, { iterationCount: i }))
      }
      // 6 s in: the 5 s pace still read, though every patch restarted React Query's interval timers.
      expect(runningReads()).toBe(2)
      await waitFor(() => expect(result.current.running.data!.map(c => c.id)).toEqual(['c1', 'c2']))
      for (let i = 4; i <= 16; i++) {
        await act(async () => { await vi.advanceTimersByTimeAsync(2_000) })
        act(() => patchConversationRows(client, 'p1', { id: 'c1' }, { iterationCount: i }))
      }
      // 32 s in: the toolbar's count read the list too (LIST_COUNT_POLL_MS).
      expect(listReads()).toBe(2)
      await waitFor(() => expect(result.current.list.data!.map(c => c.id)).toContain('c3'))
    } finally {
      vi.useRealTimers()
    }
  })

  test('a patch that changes nothing writes nothing: the query keeps its answer time', async () => {
    answer = () => json(200, [row('c1', { agentRunning: true, iterationCount: 2 })])
    const { client, wrapper } = queries()
    const { result } = renderHook(() => useRunningConversations('p1'), { wrapper })
    await waitFor(() => expect(result.current.data).toHaveLength(1))
    const before = client.getQueryState<Conversation[]>(conversationKeys.running('p1'))!
    patchConversationRows(client, 'p1', { id: 'c1' }, { iterationCount: 2 })
    expect(client.getQueryState<Conversation[]>(conversationKeys.running('p1'))!.dataUpdateCount).toBe(before.dataUpdateCount)
    patchConversationRows(client, 'p1', { id: 'c1' }, { iterationCount: 3 })
    const after = client.getQueryState<Conversation[]>(conversationKeys.running('p1'))!
    expect(after.data![0].iterationCount).toBe(3)
    // A patch is not an answer of the server.
    expect(after.dataUpdatedAt).toBe(before.dataUpdatedAt)
  })

  test('every read passes the query\'s abort signal', async () => {
    answer = () => json(200, [])
    const { wrapper } = queries()
    renderHook(() => useRunningConversations('p1'), { wrapper })
    await waitFor(() => expect(listCalls()).toHaveLength(1))
    expect(vi.mocked(fetch).mock.calls[0][1]).toEqual({ signal: expect.any(AbortSignal) })
  })
})

describe('the toolbar\'s chat count', () => {
  const LIST = '/api/conversations?projectId=p1'

  test('`poll` reads the list every 30 s while the page is shown; a reader without it does not poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      answer = () => json(200, [row('c1')])
      const { wrapper } = queries()
      const hook = renderHook(({ poll }) => useConversationList('p1', { poll }), { wrapper, initialProps: { poll: false } })
      await waitFor(() => expect(hook.result.current.data).toEqual([row('c1')]))
      await act(async () => { await vi.advanceTimersByTimeAsync(LIST_COUNT_POLL_MS * 2) })
      expect(listCalls()).toEqual([LIST])
      hook.rerender({ poll: true })
      expect(LIST_COUNT_POLL_MS).toBe(30_000)
      await act(async () => { await vi.advanceTimersByTimeAsync(LIST_COUNT_POLL_MS) })
      expect(listCalls()).toEqual([LIST, LIST])
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('the history panel\'s list (CONV-1)', () => {
  const LIST = '/api/conversations?projectId=p1'

  test('read when it comes on screen and every 5 s on the shared key; nothing while it is off screen', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      answer = () => json(200, [row('c1')])
      const { wrapper } = queries()
      const hook = renderHook(({ onScreen }) => {
        useConversationHistoryPoll('p1', onScreen)
        return useConversations('p1', 'u1')
      }, { wrapper, initialProps: { onScreen: false } })
      await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
      expect(listCalls()).toEqual([])
      hook.rerender({ onScreen: true })
      await waitFor(() => expect(hook.result.current.conversations).toEqual([row('c1')]))
      expect(listCalls()).toEqual([LIST])
      await act(async () => { await vi.advanceTimersByTimeAsync(HISTORY_POLL_MS) })
      expect(listCalls()).toEqual([LIST, LIST])
      hook.rerender({ onScreen: false })
      await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
      expect(listCalls()).toHaveLength(2)
    } finally {
      vi.useRealTimers()
    }
  })

  test('a poll whose answer did not change renders its caller not at all', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      answer = () => json(200, [row('c1')])
      const { wrapper } = queries()
      let renders = 0
      renderHook(() => { renders++; useConversationHistoryPoll('p1', true) }, { wrapper })
      await waitFor(() => expect(listCalls()).toHaveLength(1))
      const settled = renders
      await act(async () => { await vi.advanceTimersByTimeAsync(HISTORY_POLL_MS * 2) })
      expect(listCalls()).toHaveLength(3)
      expect(renders).toBe(settled)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('agentStatusSummary', () => {
  test('the running read decides what runs; the list adds the idle chats for the count', () => {
    const listed = [row('c1', { agentRunning: true }), row('c2'), row('c3')]
    const s = agentStatusSummary(listed, [row('c2', { agentRunning: true, iterationCount: 3 })])
    expect(s.activeCount).toBe(1)
    expect(s.conversations.map(c => [c.id, c.agentRunning])).toEqual([['c2', true], ['c1', false], ['c3', false]])
    expect(s.conversations[0].iterationCount).toBe(3)
  })

  test("before the running read answers, the list's flags stand; nothing read is nothing running", () => {
    expect(agentStatusSummary([row('c1', { agentRunning: true }), row('c2')], undefined).activeCount).toBe(1)
    expect(agentStatusSummary(undefined, undefined)).toEqual({ activeCount: 0, conversations: [], ownRunning: false })
  })

  test("only the viewer's own run counts as theirs; a row without an access view is the viewer's", () => {
    const view = (mine: boolean) => ({ mine, readOnly: !mine, shared: !mine, by: mine ? null : 'Bob', authorDeleted: false })
    expect(agentStatusSummary([], [row('c1', { agentRunning: true, access: view(false) })]).ownRunning).toBe(false)
    expect(agentStatusSummary([], [row('c1', { agentRunning: true, access: view(true) })]).ownRunning).toBe(true)
    expect(agentStatusSummary([], [row('c1', { agentRunning: true })]).ownRunning).toBe(true)
  })
})

describe('what the drawer learns is written into the cache, with no read (W2-D)', () => {
  function seeded(listed: Conversation[], running: Conversation[]) {
    const q = queries()
    q.client.setQueryData(conversationKeys.list('p1'), listed)
    q.client.setQueryData(conversationKeys.running('p1'), running)
    return q
  }
  const runningIds = (client: QueryClient) => client.getQueryData<Conversation[]>(conversationKeys.running('p1'))!.map(c => c.id)
  const listedRow = (client: QueryClient, id: string) => client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.find(c => c.id === id)

  test('a run that starts joins the running rows as its list row; one that ends leaves them', () => {
    const { client } = seeded([row('c1'), row('c2')], [])
    patchConversationRows(client, 'p1', { sessionId: 's-c2' }, { agentRunning: true, currentPhase: 'exploitation' })
    expect(runningIds(client)).toEqual(['c2'])
    expect(client.getQueryData<Conversation[]>(conversationKeys.running('p1'))![0]).toMatchObject({ agentRunning: true, currentPhase: 'exploitation', title: 'c2' })
    expect(listedRow(client, 'c2')).toMatchObject({ agentRunning: true, currentPhase: 'exploitation' })
    patchConversationRows(client, 'p1', { sessionId: 's-c2' }, { agentRunning: false })
    expect(runningIds(client)).toEqual([])
    expect(listedRow(client, 'c2')?.agentRunning).toBe(false)
  })

  test('a row neither cache holds is never added (nothing the person may not read appears)', () => {
    const { client } = seeded([row('c1')], [])
    patchConversationRows(client, 'p1', { sessionId: 's-unknown' }, { agentRunning: true })
    expect(runningIds(client)).toEqual([])
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))).toEqual([row('c1')])
  })

  test('only the known fields are written, and an unchanged patch keeps the same arrays', () => {
    const { client } = seeded([row('c1', { agentRunning: true })], [row('c1', { agentRunning: true })])
    const before = { list: client.getQueryData(conversationKeys.list('p1')), running: client.getQueryData(conversationKeys.running('p1')) }
    patchConversationRows(client, 'p1', { id: 'c1' }, { agentRunning: true, userId: 'u9', projectId: 'p9' } as never)
    expect(client.getQueryData(conversationKeys.running('p1'))).toBe(before.running)
    patchConversationRows(client, 'p1', { id: 'c1' }, { currentPhase: 'informational' })
    expect(client.getQueryData(conversationKeys.list('p1'))).toBe(before.list)
    expect(listedRow(client, 'c1')).not.toHaveProperty('userId')
  })

  test('a newer updatedAt puts the row where the list\'s order says (newest first)', () => {
    const { client } = seeded([row('c1', { updatedAt: '2026-11-13T12:00:02Z' }), row('c2', { updatedAt: '2026-11-13T12:00:01Z' })], [])
    patchConversationRows(client, 'p1', { id: 'c2' }, { title: 'Port scan', updatedAt: '2026-11-13T12:00:09Z' })
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.map(c => [c.id, c.title])).toEqual([['c2', 'Port scan'], ['c1', 'c1']])
  })

  test('the socket\'s run state reaches the toolbar\'s rows without a request', () => {
    const { client, wrapper } = seeded([row('c1')], [])
    const running = () => client.getQueryData<Conversation[]>(conversationKeys.running('p1'))!
    const hook = renderHook(({ running: on, phase }) => {
      useConversationRunSync('p1', 's-c1', { running: on, currentPhase: phase, iterationCount: 2 })
    }, { wrapper, initialProps: { running: false, phase: 'informational' } })
    expect(running()).toEqual([])
    hook.rerender({ running: true, phase: 'informational' })
    expect(running().map(c => c.id)).toEqual(['c1'])
    hook.rerender({ running: true, phase: 'exploitation' })
    expect(running()[0]).toMatchObject({ currentPhase: 'exploitation', iterationCount: 2 })
    hook.rerender({ running: false, phase: 'exploitation' })
    expect(running()).toEqual([])
    expect(listedRow(client, 'c1')).toMatchObject({ agentRunning: false, currentPhase: 'exploitation' })
    expect(vi.mocked(fetch)).not.toHaveBeenCalled()
  })

  test('the state a session lands with is never written: a reloaded page on a running session does not mark it idle', () => {
    const { client, wrapper } = seeded([row('c1', { agentRunning: true }), row('c2')], [row('c1', { agentRunning: true })])
    const hook = renderHook(({ sid }) => {
      useConversationRunSync('p1', sid, { running: false, currentPhase: 'informational', iterationCount: 0 })
    }, { wrapper, initialProps: { sid: 's-c1' } })
    expect(runningIds(client)).toEqual(['c1'])
    // Another session on the socket: still the landing state, nothing written for either.
    hook.rerender({ sid: 's-c2' })
    expect(runningIds(client)).toEqual(['c1'])
    expect(listedRow(client, 'c1')?.agentRunning).toBe(true)
  })

  test("a title saved by the drawer is the history's at once: the PATCH answer is the row", async () => {
    const saved = { ...row('c1', { title: 'Port scan', updatedAt: '2026-11-13T12:05:00Z' }), userId: 'u1', projectId: 'p1' }
    answer = (_url, init) => (init?.method === 'PATCH' ? json(200, saved) : json(500, {}))
    const { client, wrapper } = seeded([row('c0', { updatedAt: '2026-11-13T12:01:00Z' }), row('c1')], [])
    const { result } = renderHook(() => useChatPersistence('c1', 'p1'), { wrapper })
    await act(async () => { await result.current.updateConversation({ title: 'Port scan' }) })
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.map(c => [c.id, c.title])).toEqual([['c1', 'Port scan'], ['c0', 'c0']])
    expect(listCalls()).toEqual([])
  })

  // Final review, item 3: the agent sets the row's run state asynchronously, so a write sent just
  // before a run starts answers the database's "not running".
  test("a write's answer never takes a run off the running rows: the drawer's PATCH (title, skill)", async () => {
    const stale = { ...row('c1', { title: 'Port scan', updatedAt: '2026-11-13T12:05:00Z', agentRunning: false, currentPhase: 'informational', iterationCount: 0 }), userId: 'u1', projectId: 'p1' }
    answer = (_url, init) => (init?.method === 'PATCH' ? json(200, stale) : json(500, {}))
    const live = { agentRunning: true, currentPhase: 'exploitation', iterationCount: 4 }
    const { client, wrapper } = seeded([row('c1', live)], [row('c1', live)])
    const { result } = renderHook(() => useChatPersistence('c1', 'p1'), { wrapper })
    await act(async () => { await result.current.updateConversation({ title: 'Port scan' }) })
    expect(runningIds(client)).toEqual(['c1'])
    expect(client.getQueryData<Conversation[]>(conversationKeys.running('p1'))![0]).toMatchObject({ ...live, title: 'Port scan' })
    expect(listedRow(client, 'c1')).toMatchObject({ ...live, title: 'Port scan' })
    expect(listCalls()).toEqual([])
  })

  test("a write's answer never adds a run either: useConversations' update", async () => {
    const odd = { ...row('c2', { title: 'Renamed', agentRunning: true }), userId: 'u1', projectId: 'p1' }
    answer = (_url, init) => (init?.method === 'PATCH' ? json(200, odd) : json(500, {}))
    const { client, wrapper } = seeded([row('c2')], [])
    const { result } = renderHook(() => useConversations('p1', 'u1'), { wrapper })
    await act(async () => { await result.current.updateConversation('c2', { title: 'Renamed' }) })
    expect(runningIds(client)).toEqual([])
    expect(listedRow(client, 'c2')).toMatchObject({ title: 'Renamed', agentRunning: false })
  })

  test('a deleted conversation leaves the list and the running rows, with no read', async () => {
    answer = () => json(200, { success: true })
    const { client, wrapper } = seeded([row('c1', { agentRunning: true }), row('c2')], [row('c1', { agentRunning: true })])
    const { result } = renderHook(() => useConversations('p1', 'u1'), { wrapper })
    await act(async () => { await result.current.deleteConversation('c1') })
    expect(runningIds(client)).toEqual([])
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.map(c => c.id)).toEqual(['c2'])
    expect(listCalls()).toEqual([])
  })
})
