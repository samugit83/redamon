/**
 * The drawer's model of the open chat (useChatModel): the chat's own model, from the rows the drawer
 * already holds (the conversation list, a row it created or loaded), never a read of its own; a pick
 * changes that chat only (PUT .../model), and in a chat with no row yet the pick waits for the first
 * message's create. A refused pick says why.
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
  put: null as null | ((body: { agentModel: string }) => Response),
  calls: [] as Array<{ method: string; url: string; body?: unknown }>,
}))

const row = (id: string, sessionId: string, agentModel: string | null) => ({ id, sessionId, agentModel }) as Conversation

function queries(rows: Conversation[] | null = [row('c1', 's1', 'gpt-5'), row('c2', 's2', 'gpt-5')]) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  if (rows) client.setQueryData<Conversation[]>(conversationKeys.list('p1'), rows)
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return { client, wrapper }
}

beforeEach(() => {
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
    return json(500, { error: 'unexpected read' })
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useChatModel', () => {
  test("a listed chat with its own model shows it, not the project's, and nothing is read", () => {
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), queries())
    expect(result.current.model).toBe('gpt-5')
    expect(h.calls).toEqual([])
  })

  test("a chat with no row, or one that predates its own model, shows the project's model", () => {
    const { result, rerender } = renderHook(({ sid }) => useChatModel('p1', sid, 'claude-opus-4-6'),
      { ...queries([row('c1', 's1', null)]), initialProps: { sid: 's-new' } })
    expect(result.current.model).toBe('claude-opus-4-6')
    rerender({ sid: 's1' })
    expect(result.current.model).toBe('claude-opus-4-6')
    expect(h.calls).toEqual([])
  })

  test("a pick changes this chat's row only, and its line in the history list", async () => {
    const { client, wrapper } = queries()
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), { wrapper })
    await act(() => result.current.pick('loop/mcp'))
    expect(h.calls).toEqual([{ method: 'PUT', url: '/api/conversations/by-session/s1/model', body: { agentModel: 'loop/mcp' } }])
    await waitFor(() => expect(result.current.model).toBe('loop/mcp'))
    expect(client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.map(c => [c.sessionId, c.agentModel]))
      .toEqual([['s1', 'loop/mcp'], ['s2', 'gpt-5']])
  })

  test('a refused pick throws its reason and leaves the chat on its model', async () => {
    h.put = () => json(403, { error: 'Your access to this project does not reach this action (agent:chat, level M).', code: 'forbidden' })
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), queries())
    await expect(result.current.pick('loop/mcp')).rejects.toThrow(/level M/)
    expect(result.current.model).toBe('gpt-5')
  })

  test('a 404 for a chat the drawer has seen is a refusal, not a chat still to create', async () => {
    h.put = () => json(404, { error: 'Conversation not found', code: 'not_found' })
    const { result } = renderHook(() => useChatModel('p1', 's1', 'claude-opus-4-6'), queries())
    await expect(result.current.pick('loop/mcp')).rejects.toThrow(/not found/i)
    expect(result.current.pendingFor('s1')).toBeUndefined()
    expect(result.current.model).toBe('gpt-5')
  })

  test('in a new chat the pick waits for the create, which takes it, then the row is the chat', async () => {
    h.put = () => json(404, { error: 'Conversation not found', code: 'not_found' })
    const { result } = renderHook(() => useChatModel('p1', 's-new', 'claude-opus-4-6'), queries())
    await act(() => result.current.pick('loop/mcp'))
    expect(result.current.model).toBe('loop/mcp')
    expect(result.current.pendingFor('s-new')).toBe('loop/mcp')
    expect(result.current.pendingFor('s-other')).toBeUndefined()
    act(() => result.current.known('s-new', 'loop/mcp'))
    expect(result.current.pendingFor('s-new')).toBeUndefined()
    expect(result.current.model).toBe('loop/mcp')
  })

  test('a chat older than the list shows its own model once the drawer loads it', () => {
    const { result } = renderHook(() => useChatModel('p1', 's-old', 'claude-opus-4-6'), queries())
    expect(result.current.model).toBe('claude-opus-4-6')
    act(() => result.current.known('s-old', 'loop/mcp'))
    expect(result.current.model).toBe('loop/mcp')
    expect(h.calls).toEqual([])
  })

  test("switching chats shows each chat's own model, and the list read elsewhere updates it", () => {
    const { client, wrapper } = queries([row('c1', 's1', 'gpt-5'), row('c2', 's2', 'loop/mcp')])
    const { result, rerender } = renderHook(({ sid }) => useChatModel('p1', sid, 'claude-opus-4-6'),
      { wrapper, initialProps: { sid: 's1' } })
    expect(result.current.model).toBe('gpt-5')
    rerender({ sid: 's2' })
    expect(result.current.model).toBe('loop/mcp')
    act(() => client.setQueryData<Conversation[]>(conversationKeys.list('p1'), [row('c2', 's2', 'gpt-4.1')]))
    expect(result.current.model).toBe('gpt-4.1')
  })
})
