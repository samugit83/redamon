/**
 * The project row as one shared query (P2-2): every reader of `projectKeys.row(id)` gets one request,
 * a read that left before a write the cache holds never rolls it back, a missing answer is tried
 * again and an answer is not, and a return to the tab after the Project class's 60 s reads it again.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useProjectRow.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { projectKeys, STALE_TIME } from '@/lib/queryKeys'
import { fetchProjectRow, useProjectRow, type ProjectRow } from './useProjectRow'

const V1 = '2026-11-01T10:00:00.000Z'
const V2 = '2026-11-01T11:00:00.000Z'

let reads: number
/** What the next GET answers; a function is called per read. */
let answer: () => Response | Promise<Response>

beforeEach(() => {
  reads = 0
  answer = () => new Response(JSON.stringify({ id: 'p1', name: 'Lab', targetDomain: 'example.com', updatedAt: V1 }), { status: 200 })
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    expect(String(url)).toBe('/api/projects/p1')
    reads += 1
    return answer()
  }))
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function Reader({ name }: { name: string }) {
  const { data, error } = useProjectRow('p1')
  // The JSON row's updatedAt is the ISO string, whatever the Prisma type says.
  return <span data-testid={name}>{error ? `error:${error.message}` : String(data?.updatedAt ?? 'none')}</span>
}

function mount(client = new QueryClient(), ui = <><Reader name="a" /><Reader name="b" /></>) {
  render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>)
  return client
}

describe('useProjectRow', () => {
  test('two readers mounted together: one request', async () => {
    mount()
    await waitFor(() => expect(screen.getByTestId('b')).toHaveTextContent(V1))
    expect(screen.getByTestId('a')).toHaveTextContent(V1)
    expect(reads).toBe(1)
  })

  test('a read that left before a write the cache holds keeps the newer row', async () => {
    const client = mount(undefined, <Reader name="a" />)
    await waitFor(() => expect(screen.getByTestId('a')).toHaveTextContent(V1))

    let deliver!: () => void
    answer = () => new Promise<Response>((resolve) => {
      deliver = () => resolve(new Response(JSON.stringify({ id: 'p1', updatedAt: V1, name: 'Lab' }), { status: 200 }))
    })
    act(() => { void client.invalidateQueries({ queryKey: projectKeys.row('p1') }) })
    await waitFor(() => expect(reads).toBe(2))
    // A save answered meanwhile, with its row.
    act(() => { client.setQueryData<ProjectRow>(projectKeys.row('p1'), old => ({ ...old!, name: 'Saved', updatedAt: V2 as never })) })

    await act(async () => { deliver(); await new Promise(r => setTimeout(r, 0)) })
    expect(client.getQueryData<ProjectRow>(projectKeys.row('p1'))).toMatchObject({ name: 'Saved', updatedAt: V2 })
    expect(screen.getByTestId('a')).toHaveTextContent(V2)
  })

  test('an answer is not tried again; its message names the cause', async () => {
    answer = () => new Response(JSON.stringify({ error: 'Failed to fetch project', code: 'P1001' }), { status: 500 })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    mount(undefined, <Reader name="a" />)
    await waitFor(() => expect(screen.getByTestId('a')).toHaveTextContent('error:Failed to fetch project (P1001 · HTTP 500)'))
    expect(reads).toBe(1)
  })

  test('a missing answer is tried again, and the row loads', async () => {
    vi.useFakeTimers()
    answer = () => (reads === 1 ? Promise.reject(new TypeError('Failed to fetch')) : new Response(JSON.stringify({ id: 'p1', updatedAt: V1 }), { status: 200 }))
    mount(undefined, <Reader name="a" />)
    await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
    expect(reads).toBe(2)
    expect(screen.getByTestId('a')).toHaveTextContent(V1)
  })

  test('back to the tab after the Project class reads the row again; sooner it does not', async () => {
    vi.useFakeTimers()
    let visibility: DocumentVisibilityState = 'visible'
    vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility)
    const show = (state: DocumentVisibilityState) => {
      visibility = state
      act(() => { document.dispatchEvent(new Event('visibilitychange', { bubbles: true })) })
    }
    // The app's client turns the refocus off by default: this query turns it back on.
    mount(new QueryClient({ defaultOptions: { queries: { refetchOnWindowFocus: false } } }), <Reader name="a" />)
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads).toBe(1)

    show('hidden')
    await act(async () => { await vi.advanceTimersByTimeAsync(STALE_TIME.project - 1_000) })
    show('visible')
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads).toBe(1)

    show('hidden')
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
    show('visible')
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads).toBe(2)
  })

  test('fetchProjectRow reads now even when the cached row is fresh, and every reader gets it', async () => {
    const client = mount(undefined, <Reader name="a" />)
    await waitFor(() => expect(screen.getByTestId('a')).toHaveTextContent(V1))
    answer = () => new Response(JSON.stringify({ id: 'p1', updatedAt: V2 }), { status: 200 })
    await act(async () => { await fetchProjectRow(client, 'p1') })
    expect(reads).toBe(2)
    await waitFor(() => expect(screen.getByTestId('a')).toHaveTextContent(V2))
  })
})
