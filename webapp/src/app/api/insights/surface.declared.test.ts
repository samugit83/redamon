/**
 * @vitest-environment node
 *
 * The attack-surface route counts an endpoint known only from an API
 * specification apart from observed ones (moved from the retired
 * graph-overview and attack-surface routes). A specification can declare
 * thousands of operations no tool ever saw; counted as surface they would
 * inflate the asset path and the entry-point chart. The split is the predicate
 * recon uses, so a node an earlier release declared (no openapi_declared_only)
 * counts as declared.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { DECLARED_ONLY } from '@/lib/declaredOnly'

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overGuardProject()))
vi.mock('@/lib/access', () => ({ guardProject: vi.fn().mockResolvedValue(null) }))
vi.mock('@/lib/prisma', () => ({ default: { project: { findUnique: async () => ({ ipMode: false }) } } }))

const queries: string[] = []
let rows: (cypher: string) => Record<string, unknown>[] = () => []

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (cypher: string) => {
      queries.push(cypher)
      return { records: rows(cypher).map(row => ({ get: (k: string) => row[k] })) }
    },
    close: async () => {},
  }),
}))

const surface = await import('./surface/route')
const request = () => ({ nextUrl: new URL('http://localhost:3000/api/insights/surface?projectId=p1') }) as never
const query = (marker: string) => queries.find(q => q.includes(marker))!

beforeEach(() => {
  queries.length = 0
  rows = () => []
})

describe('the surface route: observed against declared-only', () => {
  test('the asset counts split endpoints and parameters on the declared-only predicate', async () => {
    rows = cypher => (cypher.includes('AS baseUrls')
      ? [{ baseUrls: 1, endpoints: 7, parameters: 4, declaredEndpoints: 9999, declaredParameters: 13 }]
      : [])
    const body = await (await surface.GET(request())).json()
    const q = query('AS baseUrls')
    expect(q).toContain(`${DECLARED_ONLY('e')} AS declared`)
    expect(q).toContain('count(DISTINCT CASE WHEN NOT declared THEN e END) AS endpoints')
    expect(q).toContain('count(DISTINCT CASE WHEN declared THEN p END) AS declaredParameters')
    expect(body.counts).toMatchObject({ baseUrls: 1, endpoints: 7, endpointsDeclaredOnly: 9999, parameters: 4, parametersDeclaredOnly: 13 })
  })

  test('the entry points split each category on the same predicate', async () => {
    rows = cypher => (cypher.includes('AS observed')
      ? [{ category: 'api', observed: 3, declaredOnly: 9998, quarantined: 1, anon2xx: 2, graphql: 0, introspection: 0, ide: 0 }]
      : [])
    const body = await (await surface.GET(request())).json()
    expect(query('AS observed')).toContain(`${DECLARED_ONLY('e')} AS declared`)
    expect(body.endpointCategories).toEqual([{ category: 'api', observed: 3, declaredOnly: 9998, quarantined: 1, anon2xx: 2 }])
    expect(body.counts.endpointsQuarantined).toBe(1)
  })
})
