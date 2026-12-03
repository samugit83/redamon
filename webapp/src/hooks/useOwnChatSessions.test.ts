/**
 * "Open chat" is offered only on the viewer's own sessions: read from the
 * viewer's conversation list, a row whose access view says another person
 * wrote it is not the viewer's; a list that cannot be read (no agent:chat, a
 * failure) makes no session the viewer's. The list answers its newest 200 rows:
 * a session it may have left out is read by itself once (W1 review, finding 4).
 *
 * Run: npx vitest run src/hooks/useOwnChatSessions.test.ts
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { createElement, type ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ownSessionIds, useOwnChatSessions } from './useOwnChatSessions'

const queries = () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return { wrapper: ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children) }
}

afterEach(() => vi.unstubAllGlobals())

describe('ownSessionIds', () => {
  test('the viewer\'s rows only; a row without an access view is the viewer\'s', () => {
    const ids = ownSessionIds([
      { sessionId: 's-mine', access: { mine: true } },
      { sessionId: 's-theirs', access: { mine: false } },
      { sessionId: 's-legacy' },
      { sessionId: '' }, null, 'junk',
    ])
    expect([...ids].sort()).toEqual(['s-legacy', 's-mine'])
    expect(ownSessionIds({ error: 'refused' }).size).toBe(0)
  })
})

describe('useOwnChatSessions', () => {
  test('answers from the project\'s conversation list', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify([
      { sessionId: 's-mine', access: { mine: true } }, { sessionId: 's-theirs', access: { mine: false } },
    ]), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => useOwnChatSessions('p1'), queries())
    await waitFor(() => expect(result.current('s-mine')).toBe(true))
    expect(result.current('s-theirs')).toBe(false)
    expect(fetchMock).toHaveBeenCalledWith('/api/conversations?projectId=p1', { signal: expect.any(AbortSignal) })
  })

  test('a refused or failed read makes no session the viewer\'s; no project reads nothing', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: 'refused' }), { status: 403 }))
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => useOwnChatSessions('p1'), queries())
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    expect(result.current('s-mine')).toBe(false)
    const none = renderHook(() => useOwnChatSessions(null), queries())
    expect(none.result.current('s-mine')).toBe(false)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('a new refresh key reads the list again; the same key does not', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify([{ sessionId: 's-mine' }]), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const hook = renderHook(({ open }) => useOwnChatSessions('p1', open), { ...queries(), initialProps: { open: false } })
    await waitFor(() => expect(hook.result.current('s-mine')).toBe(true))
    hook.rerender({ open: false })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    hook.rerender({ open: true })
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
  })
})

describe('a session older than the list\'s newest 200 (W1 review, finding 4)', () => {
  const recent = Array.from({ length: 200 }, (_, i) => ({ sessionId: `s-n${i}`, access: { mine: true } }))
  const answers: Record<string, unknown> = {
    '/api/conversations?projectId=p1': recent,
    '/api/conversations?projectId=p1&sessionId=s-old': [{ sessionId: 's-old', access: { mine: true } }],
    '/api/conversations?projectId=p1&sessionId=s-old-theirs': [{ sessionId: 's-old-theirs', access: { mine: false } }],
    '/api/conversations?projectId=p1&sessionId=s-gone': [],
  }
  const stub = (list: unknown = recent) => {
    const fetchMock = vi.fn(async (url: string) =>
      new Response(JSON.stringify(url === '/api/conversations?projectId=p1' ? list : answers[url]), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    return fetchMock
  }

  test('an own session the list left out is read by itself, once, and then offered', async () => {
    const fetchMock = stub()
    const { result } = renderHook(() => useOwnChatSessions('p1'), queries())
    await waitFor(() => expect(result.current('s-n0')).toBe(true))
    expect(result.current('s-old')).toBe(false)
    await waitFor(() => expect(result.current('s-old')).toBe(true))
    expect(result.current('s-old')).toBe(true)
    expect(fetchMock.mock.calls.filter(([u]) => u === '/api/conversations?projectId=p1&sessionId=s-old')).toHaveLength(1)
  })

  test('another person\'s older session, or one that is gone, is not offered', async () => {
    const fetchMock = stub()
    const { result } = renderHook(() => useOwnChatSessions('p1'), queries())
    await waitFor(() => expect(result.current('s-n0')).toBe(true))
    result.current('s-old-theirs')
    result.current('s-gone')
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3))
    await new Promise(r => setTimeout(r, 0))
    expect(result.current('s-old-theirs')).toBe(false)
    expect(result.current('s-gone')).toBe(false)
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  test('a list shorter than the limit is the whole list: nothing more is read', async () => {
    const fetchMock = stub(recent.slice(0, 5))
    const { result } = renderHook(() => useOwnChatSessions('p1'), queries())
    await waitFor(() => expect(result.current('s-n0')).toBe(true))
    expect(result.current('s-old')).toBe(false)
    await new Promise(r => setTimeout(r, 0))
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})
