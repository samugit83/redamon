/**
 * The Domain seed of a project create, a project save and MCP update_project_scope.
 *
 * Freshness audit: a seed that created a Domain left the server's cached copy of the graph, so
 * the Graph page and the partial-recon picker it feeds went without the new org until the cache's
 * TTL. A seed that created a node drops it; one that created none (every save of an unchanged
 * scope seeds again) keeps it.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

const graph = vi.hoisted(() => ({
  created: [] as number[],
  calls: [] as { query: string; params: Record<string, unknown> }[],
  fail: null as Error | null,
  closed: 0,
}))

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (query: string, params: Record<string, unknown>) => {
      if (graph.fail) throw graph.fail
      graph.calls.push({ query, params })
      const nodesCreated = graph.created.shift() ?? 0
      return { records: [], summary: { counters: { updates: () => ({ nodesCreated }) } } }
    },
    close: async () => { graph.closed += 1 },
  }),
}))

import { seedProjectDomains } from './graphSeedDomains'
import { clearCache, getCached, setCached } from '@/app/api/graph/cache'

beforeEach(() => {
  graph.created = []
  graph.calls = []
  graph.fail = null
  graph.closed = 0
  clearCache()
  setCached('p1', { nodes: [{ id: 'n1' }], links: [] })
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('seedProjectDomains', () => {
  test('MERGEs each org once on the tenant triple, provenance on create only', async () => {
    await expect(seedProjectDomains(['Example.com', 'example.com', 'example.net'], 'owner', 'p1')).resolves.toBe(true)
    expect(graph.calls.map(c => c.params)).toEqual([
      { name: 'example.com', userId: 'owner', projectId: 'p1' },
      { name: 'example.net', userId: 'owner', projectId: 'p1' },
    ])
    expect(graph.calls[0].query).toContain('MERGE (d:Domain {name: $name, user_id: $userId, project_id: $projectId})')
    expect(graph.calls[0].query).toContain('ON CREATE SET')
    expect(graph.closed).toBe(1)
  })

  test("a Domain it created drops the project's cached graph", async () => {
    graph.created = [0, 1]
    await seedProjectDomains(['example.com', 'example.net'], 'owner', 'p1')
    expect(getCached('p1')).toBeNull()
  })

  test('a seed whose Domains were all there already keeps it', async () => {
    graph.created = [0, 0]
    await seedProjectDomains(['example.com', 'example.net'], 'owner', 'p1')
    expect(getCached('p1')).not.toBeNull()
  })

  test('nothing to seed reads nothing and keeps it', async () => {
    await expect(seedProjectDomains([], 'owner', 'p1')).resolves.toBe(true)
    expect(graph.calls).toHaveLength(0)
    expect(getCached('p1')).not.toBeNull()
  })

  test('a graph failure answers false, never throws, and keeps a cache nothing was written to', async () => {
    graph.fail = new Error('neo4j down')
    await expect(seedProjectDomains(['example.com'], 'owner', 'p1')).resolves.toBe(false)
    expect(graph.closed).toBe(1)
    expect(getCached('p1')).not.toBeNull()
  })
})
