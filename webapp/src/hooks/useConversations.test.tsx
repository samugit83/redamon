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
import { LIVE_ACTIVE_POLL_MS, LIVE_IDLE_POLL_MS } from '@/lib/queryKeys'
import {
  agentStatusSummary, HISTORY_POLL_MS, useConversationHistoryPoll, useConversationList, useConversations,
  useRunningConversations, type Conversation,
} from './useConversations'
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

  test('polled on their own key (the Live class): every 5 s while a run goes, every 30 s once none does', async () => {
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
      // Nothing runs now: the next read waits for the idle pace.
      await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_IDLE_POLL_MS - 1_000) })
      expect(listCalls()).toHaveLength(2)
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
      expect(listCalls()).toHaveLength(3)
      expect(result.current.none.data).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })

  test('every read passes the query\'s abort signal', async () => {
    answer = () => json(200, [])
    const { wrapper } = queries()
    renderHook(() => useRunningConversations('p1'), { wrapper })
    await waitFor(() => expect(listCalls()).toHaveLength(1))
    expect(vi.mocked(fetch).mock.calls[0][1]).toEqual({ signal: expect.any(AbortSignal) })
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
