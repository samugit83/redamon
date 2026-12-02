/**
 * P1-14: the /graph read no longer waits for /api/user/preferences when this
 * browser remembers the Render switch as on for the project. The hint is only a
 * hint: off, or missing, still waits, and the preferences win once they answer.
 *
 * The hooks are composed the way graph/page.tsx composes them, so the assertion
 * is on the request the page would send.
 *
 * Run: npx vitest run src/app/graph/hooks/useGraphRenderGate.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'

import { useGraphViewPrefs } from '@/hooks/useUserPreferences'
import { useGraphData } from './useGraphData'
import { readRenderHint, useGraphRenderGate, writeRenderHint } from './useGraphRenderGate'

const HINT_KEY = 'redamon.graphRenderHint.p1'

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return createElement(QueryClientProvider, { client }, children)
}

function useGraphPageRead(projectId: string, activeView = 'graph') {
  const prefs = useGraphViewPrefs(projectId)
  const gate = useGraphRenderGate({
    projectId, prefsLoading: prefs.isLoading, renderEnabled: prefs.renderEnabled, activeView,
  })
  const graph = useGraphData(projectId, null, gate.fetchEnabled)
  return { gate, graph, prefs }
}

let answerPrefs: (body: unknown) => void
let fetchMock: ReturnType<typeof vi.fn>
const graphCalls = () => fetchMock.mock.calls.filter(c => String(c[0]).startsWith('/api/graph?'))

beforeEach(() => {
  window.localStorage.clear()
  const prefsAnswer = new Promise<unknown>(resolve => { answerPrefs = resolve })
  fetchMock = vi.fn(async (url: string) => {
    if (String(url).startsWith('/api/user/preferences')) return Response.json(await prefsAnswer)
    if (String(url).startsWith('/api/graph?')) {
      return new Response(JSON.stringify({ nodes: [{ id: 'n1', name: 'www.example.com', type: 'Subdomain', properties: {} }], links: [] }), {
        status: 200, headers: { etag: '"e1"' },
      })
    }
    throw new Error(`unexpected fetch ${url}`)
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.localStorage.clear()
})

describe('the graph read and the preferences', () => {
  test('a hint that Render was on starts the graph read before the preferences answer', async () => {
    window.localStorage.setItem(HINT_KEY, 'on')
    const { result } = renderHook(() => useGraphPageRead('p1'), { wrapper })

    await waitFor(() => expect(result.current.graph.data?.nodes).toHaveLength(1))
    expect(result.current.prefs.isLoading).toBe(true)
    expect(graphCalls()).toHaveLength(1)
    expect(String(graphCalls()[0][0])).toBe('/api/graph?projectId=p1')
    expect((graphCalls()[0][1] as RequestInit).priority).toBe('high')
  })

  test('without a hint the read waits for the preferences, as before', async () => {
    const { result } = renderHook(() => useGraphPageRead('p1'), { wrapper })
    await act(async () => { await new Promise(r => setTimeout(r, 20)) })
    expect(graphCalls()).toHaveLength(0)

    await act(async () => { answerPrefs({}) })
    await waitFor(() => expect(result.current.graph.data?.nodes).toHaveLength(1))
    expect(graphCalls()).toHaveLength(1)
  })

  test('a hint that Render was off waits for the preferences', async () => {
    window.localStorage.setItem(HINT_KEY, 'off')
    const { result } = renderHook(() => useGraphPageRead('p1'), { wrapper })
    await act(async () => { await new Promise(r => setTimeout(r, 20)) })
    expect(graphCalls()).toHaveLength(0)
    // Waiting is not the off state: the map does not claim rendering is off yet.
    expect(result.current.gate.renderOff).toBe(false)
  })

  test('the preferences win over a stale hint, and the hint follows them', async () => {
    window.localStorage.setItem(HINT_KEY, 'on')
    const { result } = renderHook(() => useGraphPageRead('p1'), { wrapper })
    await waitFor(() => expect(graphCalls()).toHaveLength(1))

    await act(async () => { answerPrefs({ graphView: { p1: { renderEnabled: false } } }) })
    await waitFor(() => expect(result.current.gate.renderOff).toBe(true))
    expect(result.current.gate.fetchEnabled).toBe(false)
    expect(window.localStorage.getItem(HINT_KEY)).toBe('off')
  })

  test('the other views still read the graph with Render off', async () => {
    const { result } = renderHook(() => useGraphPageRead('p1', 'table'), { wrapper })
    await act(async () => { answerPrefs({ graphView: { p1: { renderEnabled: false } } }) })
    await waitFor(() => expect(result.current.graph.data?.nodes).toHaveLength(1))
    expect(result.current.gate.fetchEnabled).toBe(true)
  })

  test('answered preferences leave a hint for the next visit', async () => {
    renderHook(() => useGraphPageRead('p1'), { wrapper })
    await act(async () => { answerPrefs({}) })
    await waitFor(() => expect(window.localStorage.getItem(HINT_KEY)).toBe('on'))
  })
})

describe('storage that refuses', () => {
  test('a throwing localStorage reads as no hint and writes nothing', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('SecurityError') })
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('QuotaExceededError') })
    expect(readRenderHint('p1')).toBeNull()
    expect(() => writeRenderHint('p1', true)).not.toThrow()
  })

  test('the page still waits for the preferences when storage throws', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('SecurityError') })
    renderHook(() => useGraphPageRead('p1'), { wrapper })
    await act(async () => { await new Promise(r => setTimeout(r, 20)) })
    expect(graphCalls()).toHaveLength(0)
  })
})
