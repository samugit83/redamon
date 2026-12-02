/**
 * The workflow badges count the project's graph by node type (PROJ-4 interim): the whole /api/graph
 * payload, so they ask for it only when the graph page would.
 *
 * - "Render off" for the project: no /api/graph request, the badges stay empty;
 * - the saved switch not read yet: nothing is fetched until it is;
 * - render on: one request, counted by type;
 * - a project not saved yet (/projects/new, UnsavedProjectContext): no request for its generated id.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/WorkflowView/useToolNodeCounts.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, waitFor, act, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import React from 'react'
import { UnsavedProjectContext, useDataNodeCounts } from './useToolNodeCounts'

const GRAPH = {
  nodes: [
    { id: '1', name: 'example.com', type: 'Domain' },
    { id: '2', name: 'www.example.com', type: 'Subdomain' },
    { id: '3', name: 'api.example.com', type: 'Subdomain' },
  ],
  links: [],
}

let prefs: Record<string, unknown>
let releasePrefs: (() => void) | null
let calls: string[]

beforeEach(() => {
  prefs = {}
  releasePrefs = null
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    const u = String(url)
    calls.push(u)
    if (u === '/api/user/preferences') {
      const answer = () => new Response(JSON.stringify(prefs), { status: 200 })
      if (!releasePrefs) return answer()
      return new Promise<Response>(resolve => { releasePrefs = () => resolve(answer()) })
    }
    if (u.startsWith('/api/graph?')) return new Response(JSON.stringify(GRAPH), { status: 200 })
    return new Response('{}', { status: 200 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function wrapper(unsaved = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return function Wrapper({ children }: { children: React.ReactNode }) {
    return (
      <QueryClientProvider client={client}>
        <UnsavedProjectContext.Provider value={unsaved}>{children}</UnsavedProjectContext.Provider>
      </QueryClientProvider>
    )
  }
}
const graphReads = () => calls.filter(u => u.startsWith('/api/graph'))
const settle = () => act(async () => { await new Promise(r => setTimeout(r, 20)) })

describe('the workflow badge counts', () => {
  test('render on: one /api/graph read, counted by node type', async () => {
    const { result } = renderHook(() => useDataNodeCounts('p1'), { wrapper: wrapper() })
    await waitFor(() => expect(result.current.dataNodeCounts.get('Subdomain')?.count).toBe(2))
    expect(result.current.dataNodeCounts.get('Domain')?.count).toBe(1)
    expect(graphReads()).toEqual(['/api/graph?projectId=p1'])
  })

  test('"Render off" for this project: the graph is never asked for', async () => {
    prefs = { graphView: { p1: { renderEnabled: false } } }
    const { result } = renderHook(() => useDataNodeCounts('p1'), { wrapper: wrapper() })
    await waitFor(() => expect(calls).toContain('/api/user/preferences'))
    await settle()
    expect(graphReads()).toEqual([])
    expect(result.current.dataNodeCounts.size).toBe(0)
  })

  test("another project's switch does not hold this one back", async () => {
    prefs = { graphView: { p2: { renderEnabled: false } } }
    renderHook(() => useDataNodeCounts('p1'), { wrapper: wrapper() })
    await waitFor(() => expect(graphReads()).toEqual(['/api/graph?projectId=p1']))
  })

  test('nothing is fetched before the saved switch is read', async () => {
    releasePrefs = () => {}
    prefs = { graphView: { p1: { renderEnabled: false } } }
    renderHook(() => useDataNodeCounts('p1'), { wrapper: wrapper() })
    await waitFor(() => expect(calls).toContain('/api/user/preferences'))
    await settle()
    expect(graphReads()).toEqual([])
    await act(async () => { releasePrefs!() })
    await settle()
    expect(graphReads()).toEqual([])
  })

  test('a project not saved yet: its generated id is never asked for', async () => {
    const { result } = renderHook(() => useDataNodeCounts('generated0123456789abcdef'), { wrapper: wrapper(true) })
    await settle()
    expect(graphReads()).toEqual([])
    expect(result.current.dataNodeCounts.size).toBe(0)
  })
})
