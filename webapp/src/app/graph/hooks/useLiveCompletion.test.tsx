/**
 * GRAPH-5: the graph page refetched the whole graph with `fresh=1` (bypassing
 * every cache) whenever a scan's status read `completed` or `error`. The
 * orchestrator keeps that status after the run, so every /graph visit to a
 * project with finished scans fired up to ten such reads. Only a scan seen
 * running on this page, then ending, may trigger one.
 *
 * Final review, item 5: with the 30 s idle poll, a scan started from another tab, MCP or the
 * scheduler could start and end between two reads, never be seen running, and never refresh the
 * graph. After the page's first read, an end also counts when the run that ended is another than
 * the one remembered (its start time), or a run key that was not there (a new partial recon run).
 *
 * Freshness audit: what was seen lived in the mount, so a scan watched running, then left when
 * /graph unmounted, ended unseen; the next visit drew the graph from the cache the visit before
 * filled. What was seen is kept per project for the tab, and the live graph is asked again on
 * every mount.
 *
 * Run: npx vitest run src/app/graph/hooks/useLiveCompletion.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'

import { useGraphData } from './useGraphData'
import { endedLive, forgetSeenScans, liveScan, statusOf, useLiveCompletion, type LiveScan } from './useLiveCompletion'

beforeEach(() => { forgetSeenScans() })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const T1 = '2026-11-13T10:00:00Z'
const T2 = '2026-11-13T10:00:40Z'
const scan = (status: string, run: string | null = T1): LiveScan => ({ status, run })

describe('endedLive', () => {
  test.each([
    [scan('running'), scan('completed'), true],
    [scan('paused'), scan('error'), true],
    [scan('stopping'), scan('completed'), true],
    [undefined, scan('completed'), false],
    [scan('idle', null), scan('completed', null), false],
    [scan('completed'), scan('completed'), false],
    [scan('running'), scan('paused'), false],
    // Another run ended since: started and finished between two reads.
    [scan('completed', T1), scan('completed', T2), true],
    [scan('error', T1), scan('completed', T2), true],
    [scan('idle', null), scan('completed', T2), true],
    [scan('completed', T1), scan('running', T2), false],
  ] as const)('%o -> %o is %s', (prev, next, expected) => {
    expect(endedLive(prev, next)).toBe(expected)
  })
})

describe('statusOf and liveScan', () => {
  test("another project's leftover state reads as unknown", () => {
    expect(statusOf({ project_id: 'pA', status: 'running' }, 'pB')).toBeUndefined()
    expect(statusOf({ project_id: 'pB', status: 'running' }, 'pB')).toBe('running')
    expect(statusOf(null, 'pB')).toBeUndefined()
    expect(liveScan({ project_id: 'pA', status: 'running', started_at: T1 }, 'pB')).toBeUndefined()
  })

  test('a run is told apart by its start time', () => {
    expect(liveScan({ project_id: 'pB', status: 'completed', started_at: T1 }, 'pB')).toEqual({ status: 'completed', run: T1 })
    expect(liveScan({ project_id: 'pB', status: 'idle' }, 'pB')).toEqual({ status: 'idle', run: null })
  })
})

describe('useLiveCompletion', () => {
  type Scans = Record<string, LiveScan | undefined>
  function mount(initial: { scope?: string; scans: Scans }) {
    const onEnded = vi.fn()
    const view = renderHook(
      ({ scope, scans }: { scope: string; scans: Scans }) => useLiveCompletion(scope, scans, onEnded),
      { initialProps: { scope: initial.scope ?? 'p1', scans: initial.scans } },
    )
    return { ...view, onEnded }
  }

  test('a scan already finished when first known fires nothing, nor do the reads of it that follow', () => {
    const { onEnded, rerender } = mount({ scans: { recon: undefined } })
    rerender({ scope: 'p1', scans: { recon: scan('completed') } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('error') } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('error') } })
    expect(onEnded).not.toHaveBeenCalled()
  })

  test("the runs the first read lists, already ended, are remembered only", () => {
    const { onEnded, rerender } = mount({ scans: { recon: undefined } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), 'partialRecon:r1': scan('completed'), 'trufflehog:git': scan('error') } })
    expect(onEnded).not.toHaveBeenCalled()
  })

  test('running then completed fires once, with the key that ended', () => {
    const { onEnded, rerender } = mount({ scans: { recon: scan('running'), gvm: scan('idle', null) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('idle', null) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('idle', null) } })
    expect(onEnded).toHaveBeenCalledTimes(1)
    expect(onEnded).toHaveBeenCalledWith(['recon'])
  })

  test('a second run of the same kind finishing fires again', () => {
    const { onEnded, rerender } = mount({ scans: { 'trufflehog:git': scan('running'), 'trufflehog:s3': scan('running') } })
    rerender({ scope: 'p1', scans: { 'trufflehog:git': scan('completed'), 'trufflehog:s3': scan('running') } })
    rerender({ scope: 'p1', scans: { 'trufflehog:git': scan('completed'), 'trufflehog:s3': scan('completed') } })
    expect(onEnded.mock.calls).toEqual([[['trufflehog:git']], [['trufflehog:s3']]])
  })

  test('a scan started elsewhere that started and ended between two reads fires once', () => {
    const { onEnded, rerender } = mount({ scans: { recon: scan('completed', T1), gvm: scan('idle', null) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed', T2), gvm: scan('idle', null) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed', T2), gvm: scan('error', T2) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed', T2), gvm: scan('error', T2) } })
    expect(onEnded.mock.calls).toEqual([[['recon']], [['gvm']]])
  })

  test('a run that appears after the first read, already ended, fires; one still running waits for its end', () => {
    const { onEnded, rerender } = mount({ scans: { recon: scan('completed') } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), 'partialRecon:r2': scan('completed', T2) } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), 'partialRecon:r2': scan('completed', T2), 'trufflehog:s3': scan('running', T2) } })
    expect(onEnded.mock.calls).toEqual([[['partialRecon:r2']]])
    rerender({ scope: 'p1', scans: { recon: scan('completed'), 'partialRecon:r2': scan('completed', T2), 'trufflehog:s3': scan('completed', T2) } })
    expect(onEnded.mock.calls).toEqual([[['partialRecon:r2']], [['trufflehog:s3']]])
  })

  test("a scanner whose status could not be read at first is remembered when it is (no colon: not a new run)", () => {
    const { onEnded, rerender } = mount({ scans: { recon: scan('completed'), gvm: undefined } })
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('error', T1) } })
    expect(onEnded).not.toHaveBeenCalled()
    rerender({ scope: 'p1', scans: { recon: scan('completed'), gvm: scan('completed', T2) } })
    expect(onEnded.mock.calls).toEqual([[['gvm']]])
  })

  test("a project switch keeps each project's scans apart, and the new project's first read is remembered only", () => {
    const { onEnded, rerender } = mount({ scope: 'pA', scans: { recon: scan('running') } })
    rerender({ scope: 'pB', scans: { recon: undefined } })
    rerender({ scope: 'pB', scans: { recon: scan('completed', T2), 'partialRecon:r9': scan('completed', T2) } })
    expect(onEnded).not.toHaveBeenCalled()
    // Back on pA, whose recon was seen running and ended while pB was shown.
    rerender({ scope: 'pA', scans: { recon: scan('completed') } })
    expect(onEnded.mock.calls).toEqual([[['recon']]])
  })

  test('a scan seen running, then left when the page unmounted, counts when the next mount reads its end', () => {
    const first = mount({ scans: { recon: scan('running') } })
    first.unmount()
    const back = mount({ scans: { recon: scan('completed') } })
    expect(first.onEnded).not.toHaveBeenCalled()
    expect(back.onEnded.mock.calls).toEqual([[['recon']]])
  })

  test('a run started and ended while the page was closed counts on the next mount; one already counted does not', () => {
    const first = mount({ scans: { recon: scan('completed', T1) } })
    first.unmount()
    const back = mount({ scans: { recon: scan('completed', T2) } })
    expect(back.onEnded.mock.calls).toEqual([[['recon']]])
    back.unmount()
    const again = mount({ scans: { recon: scan('completed', T2) } })
    expect(again.onEnded).not.toHaveBeenCalled()
  })

  test('the cleanup it returned runs on unmount', () => {
    const cleanupFn = vi.fn()
    const view = renderHook(
      ({ scans }: { scans: Record<string, LiveScan | undefined> }) => useLiveCompletion('p1', scans, () => cleanupFn),
      { initialProps: { scans: { recon: scan('running') } as Record<string, LiveScan | undefined> } },
    )
    view.rerender({ scans: { recon: scan('completed') } })
    expect(cleanupFn).not.toHaveBeenCalled()
    view.unmount()
    expect(cleanupFn).toHaveBeenCalledTimes(1)
  })
})

describe('the graph refetch the page wires to it', () => {
  let fetchMock: ReturnType<typeof vi.fn>
  const freshReads = () => fetchMock.mock.calls.filter(c => String(c[0]).includes('fresh=1')).length

  beforeEach(() => {
    fetchMock = vi.fn(async () => new Response(JSON.stringify({ nodes: [], links: [] }), {
      status: 200, headers: { etag: '"e1"' },
    }))
    vi.stubGlobal('fetch', fetchMock)
  })

  function wrapper({ children }: { children: ReactNode }) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    return createElement(QueryClientProvider, { client }, children)
  }

  function usePage(reconStatus: string | undefined, startedAt = T1) {
    const graph = useGraphData('p1')
    const state = reconStatus ? { project_id: 'p1', status: reconStatus, started_at: startedAt } : null
    useLiveCompletion('p1', { recon: liveScan(state, 'p1') }, () => {
      void graph.refetchFresh()
    })
    return graph
  }
  type PageProps = { s: string | undefined; at?: string }

  test('opening /graph on a completed recon sends no cache-busting read', async () => {
    const { result, rerender } = renderHook(({ s, at }: PageProps) => usePage(s, at), {
      wrapper, initialProps: { s: undefined } as PageProps,
    })
    rerender({ s: 'completed' })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    rerender({ s: 'completed' })
    expect(freshReads()).toBe(0)
  })

  test('a recon that finishes while the page is open sends one', async () => {
    const { result, rerender } = renderHook(({ s, at }: PageProps) => usePage(s, at), {
      wrapper, initialProps: { s: 'running' } as PageProps,
    })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    rerender({ s: 'completed' })
    await waitFor(() => expect(freshReads()).toBe(1))
  })

  test('a recon watched running, then left, that ends while /graph is closed sends one on the return', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const shared = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children)
    const first = renderHook(({ s, at }: PageProps) => usePage(s, at), {
      wrapper: shared, initialProps: { s: 'running' } as PageProps,
    })
    await waitFor(() => expect(first.result.current.data).toBeTruthy())
    first.unmount()
    expect(freshReads()).toBe(0)

    const back = renderHook(({ s, at }: PageProps) => usePage(s, at), {
      wrapper: shared, initialProps: { s: 'completed' } as PageProps,
    })
    // The cached map is drawn at once, and read past every cache behind it.
    expect(back.result.current.data).toBeTruthy()
    await waitFor(() => expect(freshReads()).toBe(1))
  })

  test('a return to /graph asks for the live graph again, behind the map it drew from the cache', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const shared = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children)
    const first = renderHook(() => useGraphData('p1'), { wrapper: shared })
    await waitFor(() => expect(first.result.current.data).toBeTruthy())
    first.unmount()
    const graphReads = () => fetchMock.mock.calls.filter(c => String(c[0]).startsWith('/api/graph')).length
    expect(graphReads()).toBe(1)

    const back = renderHook(() => useGraphData('p1'), { wrapper: shared })
    expect(back.result.current.data).toBeTruthy()
    expect(back.result.current.isLoading).toBe(false)
    await waitFor(() => expect(graphReads()).toBe(2))
    expect(freshReads()).toBe(0)
  })

  test('a recon started elsewhere that ran entirely between two polls sends one', async () => {
    const { result, rerender } = renderHook(({ s, at }: PageProps) => usePage(s, at), {
      wrapper, initialProps: { s: 'completed', at: T1 } as PageProps,
    })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    expect(freshReads()).toBe(0)
    rerender({ s: 'completed', at: T2 })
    await waitFor(() => expect(freshReads()).toBe(1))
  })
})
