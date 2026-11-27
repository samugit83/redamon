/** @vitest-environment node */
/**
 * Decision D4 on a real Neo4j: the agent's own findings are not version state.
 *
 * A version capture must leave out every `Vulnerability {source: 'agent'}` and
 * the edges that reach it (its recon parent, its ChainFinding evidence, its CVE
 * link), and the activation's clear must keep it, with its evidence, while it
 * deletes the recon nodes it hung off. The import and teardown clear keeps
 * nothing. The unit tests pin the Cypher text; this proves the predicate means
 * what it says to the database.
 *
 * Skipped unless a Neo4j answers. Run it only against a throwaway database:
 *   docker run --rm --network <net> -v "$PWD/webapp:/app" -w /app \
 *     -e NEO4J_URI=bolt://<neo4j>:7687 -e NEO4J_USER -e NEO4J_PASSWORD \
 *     node:22 node_modules/.bin/vitest run src/lib/scanSnapshot.agentFindings.integration.test.ts
 */
import { describe, test, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest'
import neo4j, { type Driver, type Session } from 'neo4j-driver'

vi.mock('@/lib/prisma', () => ({ default: {} }))

import { captureGraphSnapshot, SESSION_LABELS } from './scanSnapshot'
import { clearProjectGraph } from './graphRestore'

const URI = process.env.NEO4J_URI || 'bolt://localhost:7687'
const USER = process.env.NEO4J_USER || 'neo4j'
const PASSWORD = process.env.NEO4J_PASSWORD || ''

let driver: Driver | undefined
let session: Session | undefined
let alive = false
const RUN = Math.random().toString(36).slice(2, 10)
const PID = `D4_${RUN}`
const UID = `d4-${RUN}`
const CVE = 'CVE-2099-0404'

const SEED = `
MERGE (bu:BaseURL {url: 'https://app.example.test', user_id: $uid, project_id: $pid})
MERGE (agent:Vulnerability {id: 'agent-1', user_id: $uid, project_id: $pid})
  SET agent.source = 'agent', agent.type = 'agent_finding', agent.host = 'app.example.test'
MERGE (scanner:Vulnerability {id: 'nuclei-1', user_id: $uid, project_id: $pid}) SET scanner.source = 'nuclei'
MERGE (ac:AttackChain {chain_id: $chain, user_id: $uid, project_id: $pid})
MERGE (cf:ChainFinding {finding_id: $finding, user_id: $uid, project_id: $pid}) SET cf.chain_id = $chain
MERGE (c:CVE {id: $cve})
MERGE (bu)-[:HAS_VULNERABILITY]->(agent)
MERGE (bu)-[:HAS_VULNERABILITY]->(scanner)
MERGE (cf)-[:EVIDENCES]->(agent)
MERGE (agent)-[:INCLUDES_CVE]->(c)
`

beforeAll(async () => {
  if (!PASSWORD) return
  try {
    driver = neo4j.driver(URI, neo4j.auth.basic(USER, PASSWORD))
    session = driver.session()
    await session.run('RETURN 1')
    alive = true
  } catch { alive = false }
})

beforeEach(async () => {
  if (!alive) return
  await session!.run(SEED, { uid: UID, pid: PID, chain: `chain-${RUN}`, finding: `cf-${RUN}`, cve: CVE })
})

afterEach(async () => {
  if (!alive) return
  await session!.run('MATCH (n {project_id: $pid}) DETACH DELETE n', { pid: PID })
  await session!.run('MATCH (c:CVE {id: $cve}) WHERE NOT (c)--() DELETE c', { cve: CVE })
})

afterAll(async () => {
  if (session) await session.close()
  if (driver) await driver.close()
})

async function ids(query: string): Promise<string[]> {
  const res = await session!.run(query, { pid: PID })
  return res.records.map(r => r.get('id') as string).sort()
}

describe.skipIf(!process.env.NEO4J_PASSWORD)('D4 — agent findings and a recon version', () => {
  test('the capture leaves out the agent finding and every edge that reaches it', async ({ skip }) => {
    if (!alive) skip('no Neo4j answers')
    const snap = await captureGraphSnapshot(PID)
    const vulnIds = snap.nodes.filter(n => n.labels.includes('Vulnerability')).map(n => n.properties.id)
    expect(vulnIds).toEqual(['nuclei-1'])
    expect(snap.nodes.some(n => n.labels.includes('ChainFinding'))).toBe(false)
    expect(snap.relationships.map(r => r.type)).toEqual(['HAS_VULNERABILITY'])
    expect(snap.referenceLinks).toEqual([])
    expect(snap.summary).toEqual({ BaseURL: 1, Vulnerability: 1 })
  })

  test('the activation clear keeps the agent finding and its evidence, and deletes the recon nodes', async ({ skip }) => {
    if (!alive) skip('no Neo4j answers')
    await clearProjectGraph(session!, PID, SESSION_LABELS, { sweep: false, keepAgentFindings: true })
    expect(await ids('MATCH (n {project_id: $pid}) RETURN coalesce(n.id, n.finding_id, n.chain_id) AS id'))
      .toEqual(['agent-1', `cf-${RUN}`, `chain-${RUN}`])
    expect(await ids("MATCH (cf:ChainFinding {project_id: $pid})-[:EVIDENCES]->(v) RETURN v.id AS id"))
      .toEqual(['agent-1'])
    expect(await ids('MATCH (p)-[:HAS_VULNERABILITY]->(v {project_id: $pid}) RETURN v.id AS id')).toEqual([])
  })

  test('without the option (import, teardown) the agent finding is deleted too', async ({ skip }) => {
    if (!alive) skip('no Neo4j answers')
    await clearProjectGraph(session!, PID, SESSION_LABELS, { sweep: false })
    expect(await ids('MATCH (v:Vulnerability {project_id: $pid}) RETURN v.id AS id')).toEqual([])
  })
})
