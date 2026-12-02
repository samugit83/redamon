/**
 * Scan Timeline — which graph the screen actually fetches.
 *
 * This hook decides between the LIVE graph and a saved snapshot. Getting it wrong
 * is the F0 failure mode in miniature: the user would be looking at one version's
 * data under another version's header. It also must never send a past version
 * down the ETag/`fresh=1` path, which is only meaningful for the live graph.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useGraphData } from './useGraphData'
import { retryRead } from '@/providers/QueryProvider'

function wrapper({ children }: { children: React.ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

let fetchMock: ReturnType<typeof vi.fn>
const urls = () => fetchMock.mock.calls.map(c => String(c[0]))

beforeEach(() => {
  vi.clearAllMocks()
  fetchMock = vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    headers: new Headers({ etag: '"abc"' }),
    json: async () => ({ nodes: [], links: [] }),
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useGraphData', () => {
  test('with no version selected it reads the LIVE graph', async () => {
    const { result } = renderHook(() => useGraphData('p1'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    expect(urls()[0]).toBe('/api/graph?projectId=p1')
  })

  test('with a version selected it reads THAT version, never /api/graph', async () => {
    const { result } = renderHook(() => useGraphData('p1', 'v2'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    expect(urls()).toEqual(['/api/projects/p1/versions/v2/graph'])
    expect(urls().some(u => u.startsWith('/api/graph'))).toBe(false)
  })

  test('refetchFresh only applies to the live graph (a snapshot cannot go stale)', async () => {
    const { result } = renderHook(() => useGraphData('p1', 'v2'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    const before = fetchMock.mock.calls.length
    await result.current.refetchFresh()
    expect(fetchMock.mock.calls.length).toBe(before)

    const live = renderHook(() => useGraphData('p1'), { wrapper })
    await waitFor(() => expect(live.result.current.data).toBeTruthy())
    await live.result.current.refetchFresh()
    expect(urls().some(u => u.includes('fresh=1'))).toBe(true)
  })

  test('a version read surfaces the server reason when it has no bytes', async () => {
    fetchMock.mockResolvedValue({
      ok: false,
      status: 409,
      headers: new Headers(),
      json: async () => ({ error: 'This version has no stored snapshot', emptySnapshot: true }),
    })
    const { result } = renderHook(() => useGraphData('p1', 'v2'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(String(result.current.error)).toMatch(/no stored snapshot/)
  })

  test('a live read failure carries the route reason, its code and the status (G-9)', async () => {
    fetchMock.mockResolvedValue(new Response(
      JSON.stringify({ error: 'The graph query failed', code: 'ServiceUnavailable' }), { status: 500 }))
    const { result } = renderHook(() => useGraphData('p1'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(result.current.error?.message).toBe('The graph query failed (ServiceUnavailable · HTTP 500)')
  })

  test('a proxy page or an empty 500 still names the status', async () => {
    fetchMock.mockResolvedValue(new Response('', { status: 502 }))
    const { result } = renderHook(() => useGraphData('p1'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(result.current.error?.message).toBe('Failed to fetch graph data (empty_response · HTTP 502)')
  })

  test('no answer at all is a network error', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))
    const { result } = renderHook(() => useGraphData('p1'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(result.current.error?.message).toBe('Failed to fetch graph data (network_error)')
  })

  test('nothing is fetched without a project', () => {
    renderHook(() => useGraphData(null), { wrapper })
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test('disabled fetches nothing, and neither refetch path can sneak one through', async () => {
    const { result } = renderHook(() => useGraphData('p1', null, false), { wrapper })
    expect(fetchMock).not.toHaveBeenCalled()
    // react-query still honours an explicit refetch() on a disabled query, and
    // the graph page fires one from every recon SSE event - so the guard has to
    // live on the refetch paths too, not only on `enabled`.
    await result.current.refetch()
    await result.current.refetchFresh()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test('re-enabling fetches the graph it had been holding back', async () => {
    const { result, rerender } = renderHook(
      ({ on }: { on: boolean }) => useGraphData('p1', null, on),
      { wrapper, initialProps: { on: false } }
    )
    expect(fetchMock).not.toHaveBeenCalled()
    rerender({ on: true })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    expect(urls()).toEqual(['/api/graph?projectId=p1'])
  })

  test('live and version reads are cached under different keys', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const shared = ({ children }: { children: React.ReactNode }) =>
      <QueryClientProvider client={client}>{children}</QueryClientProvider>

    const live = renderHook(() => useGraphData('p1'), { wrapper: shared })
    await waitFor(() => expect(live.result.current.data).toBeTruthy())
    const past = renderHook(() => useGraphData('p1', 'v2'), { wrapper: shared })
    await waitFor(() => expect(past.result.current.data).toBeTruthy())

    // Two distinct requests: a cached live payload must never satisfy a version read.
    expect(urls()).toEqual(['/api/graph?projectId=p1', '/api/projects/p1/versions/v2/graph'])
  })
})

/**
 * /graph starts the read from `?project=` while ProjectProvider still reconciles the act-as cookie.
 * An admin whose remembered act-as pick outlived its 12 h cookie sends that read as themself, and
 * the route refuses it (404, the project is the account acted as). The provider then sets the
 * cookie again and holds the same project: the key is the same and a 4xx is never retried, so the
 * map stayed in error until the page was reloaded.
 */
describe('a read refused while the id was provisional', () => {
  function appWrapper() {
    const client = new QueryClient({ defaultOptions: { queries: { retry: retryRead } } })
    return ({ children }: { children: React.ReactNode }) =>
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
  }
  const refused = () => new Response(JSON.stringify({ error: 'Project not found' }), { status: 404 })
  const graph = () => new Response(JSON.stringify({ nodes: [{ id: 'n1' }], links: [] }), { status: 200 })
  const render = (wrapper: ReturnType<typeof appWrapper>) => renderHook(
    ({ provisional }: { provisional: boolean }) => useGraphData('p-early', null, true, { provisional }),
    { wrapper, initialProps: { provisional: true } },
  )

  test('is asked once more when the provider holds the project, and the map is drawn', async () => {
    fetchMock.mockReset().mockResolvedValueOnce(refused()).mockResolvedValue(graph())
    const { result, rerender } = render(appWrapper())
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(fetchMock).toHaveBeenCalledTimes(1)

    rerender({ provisional: false })
    await waitFor(() => expect(result.current.data?.nodes).toHaveLength(1))
    expect(result.current.error).toBeNull()
    expect(urls()).toEqual(['/api/graph?projectId=p-early', '/api/graph?projectId=p-early'])
  })

  test('still out when the provider settles: its refusal is asked again once it lands', async () => {
    let answer!: (r: Response) => void
    fetchMock.mockReset()
      .mockImplementationOnce(() => new Promise<Response>((r) => { answer = r }))
      .mockResolvedValue(graph())
    const { result, rerender } = render(appWrapper())
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    rerender({ provisional: false })
    answer(refused())
    await waitFor(() => expect(result.current.data?.nodes).toHaveLength(1))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  test('refused again under the settled identity: asked once more only, never in a loop', async () => {
    fetchMock.mockReset().mockImplementation(async () => refused())
    const { result, rerender } = render(appWrapper())
    await waitFor(() => expect(result.current.error).toBeTruthy())
    rerender({ provisional: false })
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
    await new Promise((r) => setTimeout(r, 30))
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(result.current.error).toBeTruthy()
  })

  test('a refusal of a settled read is the answer: not asked again', async () => {
    fetchMock.mockReset().mockImplementation(async () => refused())
    const { result } = renderHook(() => useGraphData('p-early', null, true), { wrapper: appWrapper() })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    await new Promise((r) => setTimeout(r, 30))
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})
