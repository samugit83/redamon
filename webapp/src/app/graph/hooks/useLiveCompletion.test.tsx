/**
 * GRAPH-5: the graph page refetched the whole graph with `fresh=1` (bypassing
 * every cache) whenever a scan's status read `completed` or `error`. The
 * orchestrator keeps that status after the run, so every /graph visit to a
 * project with finished scans fired up to ten such reads. Only a scan seen
 * running on this page, then ending, may trigger one.
 *
 * Run: npx vitest run src/app/graph/hooks/useLiveCompletion.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'

import { useGraphData } from './useGraphData'
import { endedLive, statusOf, useLiveCompletion } from './useLiveCompletion'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('endedLive', () => {
  test.each([
    ['running', 'completed', true],
    ['paused', 'error', true],
    ['stopping', 'completed', true],
    [undefined, 'completed', false],
    ['idle', 'completed', false],
    ['completed', 'completed', false],
    ['running', 'paused', false],
  ] as const)('%s -> %s is %s', (prev, next, expected) => {
    expect(endedLive(prev, next)).toBe(expected)
  })
})

describe('statusOf', () => {
  test("another project's leftover state reads as unknown", () => {
    expect(statusOf({ project_id: 'pA', status: 'running' }, 'pB')).toBeUndefined()
    expect(statusOf({ project_id: 'pB', status: 'running' }, 'pB')).toBe('running')
    expect(statusOf(null, 'pB')).toBeUndefined()
  })
})

describe('useLiveCompletion', () => {
  function mount(initial: { scope?: string; statuses: Record<string, string | undefined> }) {
    const onEnded = vi.fn()
    const view = renderHook(
      ({ scope, statuses }: { scope: string; statuses: Record<string, string | undefined> }) =>
        useLiveCompletion(scope, statuses, onEnded),
      { initialProps: { scope: initial.scope ?? 'p1', statuses: initial.statuses } },
    )
    return { ...view, onEnded }
  }

  test('a scan already finished at mount fires nothing', () => {
    const { onEnded, rerender } = mount({ statuses: { recon: undefined } })
    rerender({ scope: 'p1', statuses: { recon: 'completed' } })
    rerender({ scope: 'p1', statuses: { recon: 'completed', gvm: 'error' } })
    expect(onEnded).not.toHaveBeenCalled()
  })

  test('running then completed fires once, with the key that ended', () => {
    const { onEnded, rerender } = mount({ statuses: { recon: 'running', gvm: 'idle' } })
    rerender({ scope: 'p1', statuses: { recon: 'completed', gvm: 'idle' } })
    rerender({ scope: 'p1', statuses: { recon: 'completed', gvm: 'idle' } })
    expect(onEnded).toHaveBeenCalledTimes(1)
    expect(onEnded).toHaveBeenCalledWith(['recon'])
  })

  test('a second run of the same kind finishing fires again', () => {
    const { onEnded, rerender } = mount({ statuses: { 'trufflehog:git': 'running', 'trufflehog:s3': 'running' } })
    rerender({ scope: 'p1', statuses: { 'trufflehog:git': 'completed', 'trufflehog:s3': 'running' } })
    rerender({ scope: 'p1', statuses: { 'trufflehog:git': 'completed', 'trufflehog:s3': 'completed' } })
    expect(onEnded.mock.calls).toEqual([[['trufflehog:git']], [['trufflehog:s3']]])
  })

  test("a project switch forgets the previous project's running scans", () => {
    const { onEnded, rerender } = mount({ scope: 'pA', statuses: { recon: 'running' } })
    rerender({ scope: 'pB', statuses: { recon: 'completed' } })
    expect(onEnded).not.toHaveBeenCalled()
  })

  test('the cleanup it returned runs on unmount', () => {
    const cleanupFn = vi.fn()
    const view = renderHook(
      ({ statuses }: { statuses: Record<string, string | undefined> }) => useLiveCompletion('p1', statuses, () => cleanupFn),
      { initialProps: { statuses: { recon: 'running' } as Record<string, string | undefined> } },
    )
    view.rerender({ statuses: { recon: 'completed' } })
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

  function usePage(reconStatus: string | undefined) {
    const graph = useGraphData('p1')
    useLiveCompletion('p1', { recon: statusOf(reconStatus ? { project_id: 'p1', status: reconStatus } : null, 'p1') }, () => {
      void graph.refetchFresh()
    })
    return graph
  }

  test('opening /graph on a completed recon sends no cache-busting read', async () => {
    const { result, rerender } = renderHook(({ s }: { s: string | undefined }) => usePage(s), {
      wrapper, initialProps: { s: undefined as string | undefined },
    })
    rerender({ s: 'completed' })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    expect(freshReads()).toBe(0)
  })

  test('a recon that finishes while the page is open sends one', async () => {
    const { result, rerender } = renderHook(({ s }: { s: string | undefined }) => usePage(s), {
      wrapper, initialProps: { s: 'running' as string | undefined },
    })
    await waitFor(() => expect(result.current.data).toBeTruthy())
    rerender({ s: 'completed' })
    await waitFor(() => expect(freshReads()).toBe(1))
  })
})
