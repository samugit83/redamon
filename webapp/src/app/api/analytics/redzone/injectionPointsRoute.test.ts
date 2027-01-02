/**
 * Route handler tests for the Injection Points red-zone lens: scoped to the
 * source, pending leads listed with their status, Nuclei's twin named, and the
 * pages that received a POST.
 *
 * Run: npx vitest run src/app/api/analytics/redzone/injectionPointsRoute.test.ts
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { agentCandidateConfirmedOrNA } from '@/lib/graphMute'
vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overGuardProject()))
vi.mock('@/lib/access', () => ({ guardProject: vi.fn().mockResolvedValue(null) }))

const runCalls: Array<{ cypher: string; params: Record<string, unknown> }> = []
let runReturn: Array<Record<string, unknown>> = []
let posted: Array<Record<string, unknown>> = []
let shouldThrow: Error | null = null

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (cypher: string, params: Record<string, unknown>) => {
      runCalls.push({ cypher, params })
      if (shouldThrow) throw shouldThrow
      const rows = cypher.includes('injection_posts_sent') ? posted : runReturn
      return { records: rows.map(row => ({ get: (k: string) => row[k] })) }
    },
    close: async () => { /* no-op */ },
  }),
}))

const route = await import('./injectionPoints/route')

function makeRequest(projectId: string | null): any {
  const base = 'http://localhost:3000/api/analytics/redzone/injectionPoints'
  return { nextUrl: new URL(projectId ? `${base}?projectId=${projectId}` : base) }
}

beforeEach(() => { runCalls.length = 0; runReturn = []; posted = []; shouldThrow = null })

describe('injectionPoints lens route', () => {
  test('400 when projectId missing', async () => {
    expect((await route.GET(makeRequest(null))).status).toBe(400)
  })

  test('reads only this source in this project, unmuted, and keeps pending leads', async () => {
    await route.GET(makeRequest('p1'))
    const { cypher, params } = runCalls[0]
    expect(cypher).toContain("(v:Vulnerability {project_id: $pid, source: 'injection_point_scan'})")
    expect(cypher).toContain("(n:Vulnerability {project_id: $pid, source: 'nuclei'})")
    expect(cypher).toContain('stale_since IS NULL')
    // A working view: the rule that keeps leads out of the report must not run here.
    expect(cypher).not.toContain(agentCandidateConfirmedOrNA('v'))
    expect(cypher).toMatch(/LIMIT \d+/)
    expect(params).toEqual({ pid: 'p1' })
  })

  test('maps rows, coerces Neo4j ints and joins the Nuclei templates', async () => {
    runReturn = [
      { nodeId: '1', host: '10.0.0.5', path: '/search', injectionClass: 'sql_injection', engine: 'mysql', status: 'pending',
        confidence: 0.7, nuclei: ['sqli-error-based', 'sqli-time'] },
      { nodeId: '2', host: '10.0.0.5', path: '/go', injectionClass: 'open_redirect', status: 'finding',
        confidence: { low: 1 }, nuclei: [] },
      { nodeId: '3', host: '10.0.0.5', path: '/hook', injectionClass: 'ssrf', status: 'confirmed', confidence: 0.3, nuclei: null,
        jevFetch: { low: 82 } },
    ]
    const body = await (await route.GET(makeRequest('p1'))).json()
    expect(body.meta).toEqual({ totalRows: 3, pending: 1, formTests: 0 })
    expect(body.sheets.leads.map((r: { nuclei: string }) => r.nuclei)).toEqual(['sqli-error-based, sqli-time', '', ''])
    expect(body.sheets.leads[1].confidence).toBe(1)
    expect(body.sheets.leads.map((r: { jevFetch: number | null }) => r.jevFetch)).toEqual([null, null, 82])
  })

  test('lists the pages that received a POST, a muted one too', async () => {
    posted = [{ nodeId: '7', baseUrl: 'http://10.0.0.5', path: '/contact', postsSent: { low: 40 },
      firstAt: '2026-01-02T03:04:05.000+00:00', updatedAt: '2026-01-02T03:05:00.000+00:00' }]
    const body = await (await route.GET(makeRequest('p1'))).json()
    expect(body.sheets.formTests).toEqual([{ ...posted[0], postsSent: 40 }])
    expect(body.meta.formTests).toBe(1)
    const { cypher, params } = runCalls[1]
    expect(cypher).toContain('(e:Endpoint {project_id: $pid})')
    expect(cypher).not.toContain('Muted')
    expect(params).toEqual({ pid: 'p1' })
  })

  test('500 on query failure', async () => {
    shouldThrow = new Error('neo4j down')
    expect((await route.GET(makeRequest('p1'))).status).toBe(500)
  })
})
