/**
 * The drawer's model of the open chat (useChatModel): read from the chat's own row, so it follows
 * the chat and not the project; a pick changes that chat only (PUT .../model), and in a chat with no
 * row yet the pick waits for the first message's create. A refused pick says why.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useChatModel.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { conversationKeys, type Conversation } from '@/hooks/useConversations'
import { useChatModel } from './useChatModel'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const h = vi.hoisted(() => ({
  rows: {} as Record<string, { sessionId: string; agentModel: string | null }>,
  put: null as null | ((body: { agentModel: string }) => Response),
  calls: [] as Array<{ method: string; url: string; body?: unknown }>,
}))

function queries() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return { client, wrapper }
}

beforeEach(() => {
  h.rows = { s1: { sessionId: 's1', agentModel: 'gpt-5' } }
  h.put = null
  h.calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    h.calls.push({ method, url, body })
    if (method === 'PUT') {
      if (h.put) return h.put(body)
      return json(200, { id: 'c1', sessionId: 's1', agentModel: body.agentModel })
    }
    const sid = new URL(url, 'http://x').searchParams.get('sessionId') ?? ''
    return json(200, h.rows[sid] ? [h.rows[sid]] : [])
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useChatModel', () => {
  test("a chat with its own model shows it, not the project's", async () => {
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), queries())
    expect(result.current.model).toBe('claude-opus-4-6')
    await waitFor(() => expect(result.current.model).toBe('gpt-5'))
    expect(h.calls[0].url).toBe('/api/conversations?projectId=p1&sessionId=s1')
  })

  test("a chat with no row yet shows the project's model", async () => {
    const { result } = renderHook(() => useChatModel('p1', 's-new', 'claude-opus-4-6'), queries())
    await waitFor(() => expect(h.calls).toHaveLength(1))
    expect(result.current.model).toBe('claude-opus-4-6')
  })

  test("a pick changes this chat's row only, and its line in the history list", async () => {
    const { client, wrapper } = queries()
    client.setQueryData<Conversation[]>(conversationKeys.list('p1'), [
      { id: 'c1', sessionId: 's1', agentModel: 'gpt-5' } as Conversation,
      { id: 'c2', sessionId: 's2', agentModel: 'gpt-5' } as Conversation,
    ])
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), { wrapper })
    await waitFor(() => expect(result.current.model).toBe('gpt-5'))
    await act(() => result.current.pick('loop/mcp'))
    expect(h.calls.at(-1)).toEqual({ method: 'PUT', url: '/api/conversations/by-session/s1/model', body: { agentModel: 'loop/mcp' } })
    // React Query tells its readers on the next tick.
    await waitFor(() => expect(result.current.model).toBe('loop/mcp'))
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.map(c => [c.sessionId, c.agentModel]))
      .toEqual([['s1', 'loop/mcp'], ['s2', 'gpt-5']])
  })

  test('a refused pick throws its reason and leaves the chat on its model', async () => {
    h.put = () => json(403, { error: 'Your access to this project does not reach this action (agent:chat, level M).', code: 'forbidden' })
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), queries())
    await waitFor(() => expect(result.current.model).toBe('gpt-5'))
    await expect(result.current.pick('loop/mcp')).rejects.toThrow(/level M/)
    expect(result.current.model).toBe('gpt-5')
  })

  test('in a new chat the pick waits for the create, which takes it, then the row is the chat', async () => {
    const { result } = renderHook(() => useChatModel('p1', 's-new', 'claude-opus-4-6'), queries())
    await waitFor(() => expect(h.calls).toHaveLength(1))
    await act(() => result.current.pick('loop/mcp'))
    expect(h.calls.filter(c => c.method === 'PUT')).toEqual([])
    expect(result.current.model).toBe('loop/mcp')
    expect(result.current.pendingFor('s-new')).toBe('loop/mcp')
    expect(result.current.pendingFor('s-other')).toBeUndefined()
    act(() => result.current.created('s-new', 'loop/mcp'))
    expect(result.current.pendingFor('s-new')).toBeUndefined()
    expect(result.current.model).toBe('loop/mcp')
  })

  test("switching chats shows each chat's own model", async () => {
    h.rows.s2 = { sessionId: 's2', agentModel: 'loop/mcp' }
    const { result, rerender } = renderHook(({ sid }) => useChatModel('p1', sid, 'claude-opus-4-6'),
      { ...queries(), initialProps: { sid: 's1' } })
    await waitFor(() => expect(result.current.model).toBe('gpt-5'))
    rerender({ sid: 's2' })
    await waitFor(() => expect(result.current.model).toBe('loop/mcp'))
    rerender({ sid: 's1' })
    expect(result.current.model).toBe('gpt-5')
  })
})
