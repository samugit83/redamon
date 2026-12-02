/**
 * The person's own permissions are one query (X-2): every reader on screen shares one request, a
 * 403 from any query or mutation reads them again (it can mean an administrator just changed them),
 * and another person's answer is never shown.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useOwnPermissions.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, waitFor } from '@testing-library/react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ApiError } from '@/lib/apiError'
import { projectKeys, userKeys } from '@/lib/queryKeys'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { useOwnPermissions } from './useOwnPermissions'

const viewOf = (userId: string, held: string[]) => ({
  userId, accountType: 'member', enforced: true, assignment: { sets: [], overrides: [] }, sets: [], missingSets: [], held, explain: [],
})
let held: Record<string, string[]>
let permissionsStatus: number
let fetchMock: ReturnType<typeof vi.fn>
const permissionReads = (userId = 'self-1') => fetchMock.mock.calls.filter(([url]) => url === `/api/users/${userId}/permissions`)

beforeEach(() => {
  held = { 'self-1': ['recon:read'], 'self-2': ['graph:read'] }
  permissionsStatus = 200
  fetchMock = vi.fn(async (url: string) => {
    const m = /^\/api\/users\/([^/]+)\/permissions$/.exec(url)
    if (m) {
      return permissionsStatus === 200
        ? new Response(JSON.stringify(viewOf(m[1], held[m[1]] ?? [])), { status: 200 })
        : new Response(JSON.stringify({ error: 'Forbidden', code: 'forbidden' }), { status: permissionsStatus })
    }
    return new Response('{}', { status: 200 })
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const refused = (status: number) => new ApiError({ reason: 'Refused', status, code: status === 403 ? 'forbidden' : 'error' })

/** Two readers of the person's permissions, plus a query and a mutation that can be refused. */
function useScreen(selfId: string, otherStatus: { current: number }) {
  const first = useOwnPermissions(selfId)
  const second = useOwnPermissions(selfId)
  const other = useQuery({
    queryKey: projectKeys.graph('project-1'),
    queryFn: async () => { if (otherStatus.current !== 200) throw refused(otherStatus.current); return 'rows' },
    enabled: false,
    retry: false,
  })
  const write = useMutation({
    mutationFn: async () => { if (otherStatus.current !== 200) throw refused(otherStatus.current); return 'saved' },
  })
  return { first, second, other, write }
}

describe('the own-permissions query', () => {
  test('two readers make one request', async () => {
    const { result } = renderHook(() => useScreen('self-1', { current: 200 }))
    await waitFor(() => expect(result.current.first.data?.held).toEqual(['recon:read']))
    expect(result.current.second.data?.held).toEqual(['recon:read'])
    expect(permissionReads()).toHaveLength(1)
  })

  test('a 403 from another query reads them again', async () => {
    const status = { current: 403 }
    const { result } = renderHook(() => useScreen('self-1', status))
    await waitFor(() => expect(result.current.first.isSuccess).toBe(true))
    held['self-1'] = []
    await act(async () => { await result.current.other.refetch() })
    await waitFor(() => expect(result.current.first.data?.held).toEqual([]))
    expect(permissionReads()).toHaveLength(2)
  })

  test('a 403 from a mutation reads them again', async () => {
    const status = { current: 403 }
    const { result } = renderHook(() => useScreen('self-1', status))
    await waitFor(() => expect(result.current.first.isSuccess).toBe(true))
    await act(async () => { await result.current.write.mutateAsync().catch(() => undefined) })
    await waitFor(() => expect(permissionReads()).toHaveLength(2))
  })

  test('another failure (a 500, a 401) leaves them as they are', async () => {
    const status = { current: 500 }
    const { result } = renderHook(() => useScreen('self-1', status))
    await waitFor(() => expect(result.current.first.isSuccess).toBe(true))
    await act(async () => { await result.current.other.refetch() })
    status.current = 401
    await act(async () => { await result.current.write.mutateAsync().catch(() => undefined) })
    await act(async () => {})
    expect(permissionReads()).toHaveLength(1)
  })

  test('a 403 on the permissions read itself is not asked again in a loop', async () => {
    permissionsStatus = 403
    const { result } = renderHook(() => useScreen('self-1', { current: 200 }))
    await waitFor(() => expect(result.current.first.isError).toBe(true))
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
    expect(permissionReads()).toHaveLength(1)
  })

  test('the 403 subscription ends with the last reader', async () => {
    const status = { current: 403 }
    const { result, unmount, queryClient } = renderHook(() => useScreen('self-1', status))
    await waitFor(() => expect(result.current.first.isSuccess).toBe(true))
    unmount()
    const later = queryClient.getQueryCache().build(queryClient, { queryKey: projectKeys.graph('project-2'), queryFn: async () => { throw refused(403) }, retry: false })
    await later.fetch().catch(() => undefined)
    expect(queryClient.getQueryState(userKeys.permissions('self-1'))?.isInvalidated).toBe(false)
  })

  test("another person's permissions are never shown for this one", async () => {
    const { result, rerender } = renderHook(({ selfId }) => useOwnPermissions(selfId), { initialProps: { selfId: 'self-1' } })
    await waitFor(() => expect(result.current.data?.held).toEqual(['recon:read']))
    rerender({ selfId: 'self-2' })
    expect(result.current.data).toBeUndefined()
    await waitFor(() => expect(result.current.data?.held).toEqual(['graph:read']))
    expect(permissionReads('self-2')).toHaveLength(1)
  })
})
