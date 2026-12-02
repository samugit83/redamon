/**
 * The person's saved MCP servers are one query for the tool matrix and the AI drawer's tooltip; the
 * MCP Servers tab reads the list fresh after each write, which updates both.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useMcpServers.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, waitFor } from '@testing-library/react'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { readMcpServersFresh, serversOf, useMcpServers } from './useMcpServers'

interface Server { id: string; name: string }
let servers: Server[]
let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  servers = [{ id: 's1', name: 'Lab tools' }]
  fetchMock = vi.fn(async () => new Response(JSON.stringify({ servers, stdioAllowed: true }), { status: 200 }))
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('useMcpServers', () => {
  test('the matrix and the drawer make one request', async () => {
    const { result } = renderHook(() => [
      useMcpServers('user-1', { select: serversOf<Server> }),
      useMcpServers('user-1', { select: serversOf<Server> }),
    ])
    await waitFor(() => expect(result.current[0].data).toEqual(servers))
    expect(result.current[1].data).toEqual(servers)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0][0]).toBe('/api/users/user-1/mcp')
  })

  test('a fresh read after a write on the tab reaches every reader', async () => {
    const { result, queryClient } = renderHook(() => useMcpServers('user-1', { select: serversOf<Server> }))
    await waitFor(() => expect(result.current.data).toHaveLength(1))
    servers = [...servers, { id: 's2', name: 'Recon tools' }]
    await act(async () => { await readMcpServersFresh(queryClient, 'user-1') })
    await waitFor(() => expect(result.current.data?.map(s => s.id)).toEqual(['s1', 's2']))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  test('not read in a collaborator form (the owner catalog answers there)', async () => {
    renderHook(() => useMcpServers('user-1', { enabled: false }))
    await act(async () => {})
    expect(fetchMock).not.toHaveBeenCalled()
  })
})
