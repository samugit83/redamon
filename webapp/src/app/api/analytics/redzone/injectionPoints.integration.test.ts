/**
 * LIVE integration test: injection point leads in the Injection Points tab and in
 * the Parameter Matrix, on the Cypher both routes really run.
 *
 * A lead links to its Parameter before anyone proved it. The tab lists it; the
 * matrix, which says "injectable", must wait for the agent's CONFIRMS edge.
 * Seeds one throwaway tenant and deletes it. Skips when Neo4j is not reachable.
 *
 * Run: set -a; . ../.env; set +a; \
 *      npx vitest run src/app/api/analytics/redzone/injectionPoints.integration.test.ts
 * @vitest-environment node
 */
import { describe, test, expect, beforeAll, afterAll, vi } from 'vitest'
import neo4j, { type Driver } from 'neo4j-driver'

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overGuardProject()))
vi.mock('@/lib/access', () => ({ guardProject: vi.fn().mockResolvedValue(null) }))

const PASSWORD = process.env.NEO4J_PASSWORD
const driver: Driver | null = PASSWORD
  ? neo4j.driver(process.env.NEO4J_TEST_URI || 'bolt://localhost:7687', neo4j.auth.basic(process.env.NEO4J_USER || 'neo4j', PASSWORD))
  : null
vi.mock('@/app/api/graph/neo4j', () => ({ getGraphSession: () => driver!.session() }))

const reachable = driver ? await driver.verifyConnectivity().then(() => true, () => false) : false
const PID = `ip-redzone-itest-${Date.now()}`
const UID = 'ip-redzone-itest'
const BASE = 'http://shop.example.test'

async function run(cypher: string, params: Record<string, unknown> = {}) {
  const session = driver!.session()
  try { return await session.run(cypher, { pid: PID, uid: UID, base: BASE, ...params }) } finally { await session.close() }
}

type Row = Record<string, unknown>

async function answer(tab: 'injectionPoints' | 'paramMatrix') {
  const { GET } = tab === 'injectionPoints' ? await import('./injectionPoints/route') : await import('./paramMatrix/route')
  const url = new URL(`http://localhost:3000/api/analytics/redzone/${tab}?projectId=${PID}`)
  const res = await GET({ nextUrl: url } as never)
  expect(res.status).toBe(200)
  return await res.json() as { rows: Row[]; sheets: { leads: Row[]; formTests: Row[] } }
}

async function rows(tab: 'injectionPoints' | 'paramMatrix') {
  const body = await answer(tab)
  return tab === 'injectionPoints' ? body.sheets.leads : body.rows
}

describe.skipIf(!reachable)('injection point leads in the Red Zone', () => {
  beforeAll(async () => {
    await run(`
      CREATE (e:Endpoint {path: '/search', method: 'GET', baseurl: $base, user_id: $uid, project_id: $pid})
      CREATE (p:Parameter {name: 'q', position: 'query', endpoint_path: '/search', baseurl: $base, user_id: $uid, project_id: $pid})
      CREATE (e)-[:HAS_PARAMETER]->(p)
      CREATE (v:Vulnerability {id: 'lead-1', source: 'injection_point_scan', name: 'Possible query injection in field "q" (GET)',
        injection_class: 'sql_injection', injection_proof: 'boolean', injection_field: 'q', injection_position: 'query',
        injection_where: 'value', http_method: 'GET', severity: 'info', confidence: 0.7, needs_agent_confirmation: true,
        path: '/search', host: 'shop.example.test', matched_at: $base + '/search',
        user_id: $uid, project_id: $pid, updated_at: datetime()})
      CREATE (e)-[:HAS_VULNERABILITY]->(v) CREATE (v)-[:AFFECTS_PARAMETER]->(p)`)
  })
  afterAll(async () => {
    if (!reachable) return
    await run('MATCH (n {project_id: $pid, user_id: $uid}) DETACH DELETE n')
    await driver!.close()
  })

  test('an unproven lead is in the tab and not in the matrix', async () => {
    expect(await rows('injectionPoints')).toMatchObject([{ field: 'q', status: 'pending', nuclei: '' }])
    expect(await rows('paramMatrix')).toEqual([])
  })

  test("Nuclei's finding on the same field is named beside the lead, and keeps its own row in the matrix", async () => {
    await run(`
      MATCH (p:Parameter {name: 'q', project_id: $pid, user_id: $uid})
      CREATE (n:Vulnerability {id: 'nuc-1', source: 'nuclei', template_id: 'sqli-error-based', name: 'Error based SQLi',
        severity: 'critical', matcher_name: 'word', fuzzing_method: 'GET', fuzzing_position: 'query',
        user_id: $uid, project_id: $pid, updated_at: datetime()})
      CREATE (n)-[:AFFECTS_PARAMETER]->(p)`)
    expect(await rows('injectionPoints')).toMatchObject([{ field: 'q', nuclei: 'sqli-error-based' }])
    expect((await rows('paramMatrix')).map(r => [r.vulnId, r.matcherName])).toEqual([['nuc-1', 'word']])
  })

  test('a page that received form tests is listed, muted or not; a page that received none is not', async () => {
    expect((await answer('injectionPoints')).sheets.formTests).toEqual([])
    await run(`
      CREATE (:Endpoint {path: '/orders', method: 'POST', baseurl: $base, user_id: $uid, project_id: $pid, muted: true,
        injection_posts_sent: 12, injection_posts_first_at: '2026-01-02T10:00:00Z', injection_posts_last_at: '2026-01-02T10:00:09Z'})
      CREATE (:Endpoint {path: '/quiet', method: 'POST', baseurl: $base, user_id: $uid, project_id: $pid})`)
    expect((await answer('injectionPoints')).sheets.formTests).toMatchObject([
      { baseUrl: BASE, path: '/orders', postsSent: 12, firstAt: '2026-01-02T10:00:00Z', updatedAt: '2026-01-02T10:00:09Z' },
    ])
  })

  test('once the agent proved it, the matrix shows it with proof, method and position', async () => {
    await run(`
      MATCH (v:Vulnerability {id: 'lead-1', project_id: $pid, user_id: $uid})
      CREATE (:ChainFinding {id: 'cf-1', finding_type: 'vulnerability_confirmed', user_id: $uid, project_id: $pid})-[:CONFIRMS]->(v)`)
    expect(await rows('injectionPoints')).toMatchObject([{ field: 'q', status: 'confirmed' }])
    const ours = (await rows('paramMatrix')).filter(r => r.vulnId === 'lead-1')
    expect(ours).toMatchObject([{ matcherName: 'boolean', fuzzingMethod: 'GET', fuzzingPosition: 'query' }])
  })
})
