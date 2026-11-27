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
import { ownSessionIds, useOwnChatSessions } from './useOwnChatSessions'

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
    const { result } = renderHook(() => useOwnChatSessions('p1'))
    await waitFor(() => expect(result.current('s-mine')).toBe(true))
    expect(result.current('s-theirs')).toBe(false)
    expect(fetchMock).toHaveBeenCalledWith('/api/conversations?projectId=p1')
  })

  test('a refused or failed read makes no session the viewer\'s; no project reads nothing', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: 'refused' }), { status: 403 }))
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => useOwnChatSessions('p1'))
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    expect(result.current('s-mine')).toBe(false)
    const none = renderHook(() => useOwnChatSessions(null))
    expect(none.result.current('s-mine')).toBe(false)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})
