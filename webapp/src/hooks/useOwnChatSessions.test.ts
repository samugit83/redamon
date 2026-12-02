/**
 * "Open chat" is offered only on the viewer's own sessions: read from the
 * viewer's conversation list, a row whose access view says another person
 * wrote it is not the viewer's; a list that cannot be read (no agent:chat, a
 * failure) makes no session the viewer's.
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
    expect(fetchMock).toHaveBeenCalledWith('/api/conversations?projectId=p1')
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
