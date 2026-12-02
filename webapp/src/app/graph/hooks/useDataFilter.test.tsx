/**
 * The Data filter on /graph.
 *
 * - GRAPH-11: the selected filter belongs to one project. Kept across a switch,
 *   project B's tables, counts and bottom bar showed the (empty) result of A's
 *   filter.
 * - GRAPH-4: clearing or deleting a filter, or switching project, while its
 *   query ran left "Loading graph data..." on the map and both tables for good.
 *
 * The two hooks are composed the way graph/page.tsx composes them.
 *
 * Run: npx vitest run src/app/graph/hooks/useDataFilter.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { useMemo } from 'react'
import { useDataFilterGraph, useFilterSelection } from './useDataFilter'
import type { GraphLink, GraphNode } from '../types'

afterEach(cleanup)

type Answer = { nodes: GraphNode[]; links: GraphLink[] } | { error: string }

const node = (id: string): GraphNode => ({ id, name: `${id}.example.com`, type: 'Subdomain', properties: {} } as GraphNode)

const VIEWS: Record<string, Array<{ id: string; cypherQuery: string }>> = {
  pA: [{ id: 'fA', cypherQuery: 'MATCH (n:Subdomain) RETURN n' }],
  pB: [{ id: 'fB', cypherQuery: 'MATCH (n:IP) RETURN n' }],
}

/** An executeCypher whose answers the test releases one by one. */
function deferredExecute() {
  const pending: Array<{ cypher: string; resolve: (a: Answer) => void }> = []
  const executeCypher = vi.fn((cypher: string) => new Promise<Answer>(resolve => { pending.push({ cypher, resolve }) }))
  return { executeCypher, pending }
}

function mountPage(execute: (cypher: string) => Promise<Answer>, initial = { projectId: 'pA', refreshKey: 0 }) {
  const toast = { error: vi.fn() }
  const view = renderHook(({ projectId, refreshKey }: { projectId: string; refreshKey: number }) => {
    const [selectedFilterId, setSelectedFilterId] = useFilterSelection(projectId)
    const selectedFilterCypherQuery = useMemo(
      () => VIEWS[projectId]?.find(v => v.id === selectedFilterId)?.cypherQuery ?? null,
      [projectId, selectedFilterId],
    )
    const filter = useDataFilterGraph({ projectId, selectedFilterCypherQuery, executeCypher: execute, refreshKey, toast })
    return { selectedFilterId, setSelectedFilterId, ...filter }
  }, { initialProps: initial })
  return { ...view, toast }
}

const flush = () => act(async () => { await Promise.resolve() })

describe('a project switch resets the filter (GRAPH-11)', () => {
  test('the selection is dropped, and not restored on coming back', () => {
    const { result, rerender } = mountPage(deferredExecute().executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    expect(result.current.selectedFilterId).toBe('fA')

    rerender({ projectId: 'pB', refreshKey: 0 })
    expect(result.current.selectedFilterId).toBeNull()
    expect(result.current.filterGraphData).toBeNull()

    rerender({ projectId: 'pA', refreshKey: 0 })
    expect(result.current.selectedFilterId).toBeNull()
  })

  test("project A's answer never lands in project B", async () => {
    const { executeCypher, pending } = deferredExecute()
    const { result, rerender } = mountPage(executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    expect(result.current.filterLoading).toBe(true)

    rerender({ projectId: 'pB', refreshKey: 0 })
    expect(result.current.filterLoading).toBe(false)

    await act(async () => { pending[0].resolve({ nodes: [node('a')], links: [] }) })
    expect(result.current.filterGraphData).toBeNull()
    expect(result.current.filterLoading).toBe(false)
  })
})

describe('cancelling a running filter query clears the spinner (GRAPH-4)', () => {
  test('clearing the filter while its query runs', async () => {
    const { executeCypher, pending } = deferredExecute()
    const { result } = mountPage(executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    expect(result.current.filterLoading).toBe(true)

    act(() => result.current.setSelectedFilterId(null))
    expect(result.current.filterLoading).toBe(false)

    await act(async () => { pending[0].resolve({ nodes: [node('a')], links: [] }) })
    expect(result.current.filterLoading).toBe(false)
    expect(result.current.filterGraphData).toBeNull()
  })

  test('the answer of the selected filter ends the loading', async () => {
    const { executeCypher, pending } = deferredExecute()
    const { result } = mountPage(executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    await act(async () => { pending[0].resolve({ nodes: [node('a')], links: [] }) })
    expect(result.current.filterLoading).toBe(false)
    expect(result.current.filterGraphData?.nodes.map(n => n.id)).toEqual(['a'])
    expect(result.current.filterGraphData?.projectId).toBe('pA')
  })
})

describe('a live refresh', () => {
  test('keeps the previous answer on screen instead of a spinner, then replaces it', async () => {
    const { executeCypher, pending } = deferredExecute()
    const { result, rerender } = mountPage(executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    await act(async () => { pending[0].resolve({ nodes: [node('a')], links: [] }) })

    rerender({ projectId: 'pA', refreshKey: 1 })
    expect(executeCypher).toHaveBeenCalledTimes(2)
    expect(result.current.filterLoading).toBe(false)
    expect(result.current.filterGraphData?.nodes.map(n => n.id)).toEqual(['a'])

    await act(async () => { pending[1].resolve({ nodes: [node('a'), node('b')], links: [] }) })
    expect(result.current.filterGraphData?.nodes.map(n => n.id)).toEqual(['a', 'b'])
  })

  test('an answer overtaken by a newer refresh is dropped', async () => {
    const { executeCypher, pending } = deferredExecute()
    const { result, rerender } = mountPage(executeCypher)
    act(() => result.current.setSelectedFilterId('fA'))
    rerender({ projectId: 'pA', refreshKey: 1 })
    await act(async () => { pending[1].resolve({ nodes: [node('new')], links: [] }) })
    await act(async () => { pending[0].resolve({ nodes: [node('old')], links: [] }) })
    expect(result.current.filterGraphData?.nodes.map(n => n.id)).toEqual(['new'])
  })
})

describe('a failing filter', () => {
  test('draws the unfiltered graph and says why once per filter and reason', async () => {
    const execute = vi.fn(async (): Promise<Answer> => ({ error: 'Write operations are not allowed (HTTP 400)' }))
    const { result, rerender, toast } = mountPage(execute)
    act(() => result.current.setSelectedFilterId('fA'))
    await flush()
    expect(result.current.filterLoading).toBe(false)
    expect(result.current.filterGraphData).toBeNull()

    rerender({ projectId: 'pA', refreshKey: 1 })
    await flush()
    expect(toast.error).toHaveBeenCalledTimes(1)
    expect(toast.error).toHaveBeenCalledWith('Write operations are not allowed (HTTP 400)', 'Data filter failed: showing the unfiltered graph')
  })
})
