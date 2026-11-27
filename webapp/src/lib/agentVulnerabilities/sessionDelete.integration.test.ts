/** @vitest-environment node */
/**
 * The session delete's Cypher on a real Neo4j holding the production uniqueness constraints: the
 * preview's counts, the `delete` mode's decisions (shared and protected kept, a mute rule's mute is not
 * a decision), the `keep` mode, the tenant key, the orphan reconcile keeping agent vulnerabilities, the
 * audit hook rolling the graph back, two deletes of one session at once, and the agent's promotion
 * racing the delete writing nothing.
 *
 * Skipped unless a Neo4j answers. Against a throwaway container (never the stack's graph):
 *   docker run -d --rm --name av-neo4j -p 127.0.0.1:27687:7687 -e NEO4J_AUTH=neo4j/<password> neo4j:5.26-community
 *   NEO4J_URI=bolt://127.0.0.1:27687 NEO4J_USER=neo4j NEO4J_PASSWORD=<password> \
 *     npx vitest run src/lib/agentVulnerabilities/sessionDelete.integration.test.ts
 *   docker rm -f av-neo4j
 *
 * The constraints are rendered from graph_db/schema_keys.py the way graph_db/schema.py's
 * build_constraints does, so a seed the real graph would refuse fails here too. Each test seeds its own
 * project id and deletes it afterwards. The promotion's guard is read from graph_db/agent_vulnerability.py,
 * so the race is checked against the statement the agent runs.
 */
import { describe, test, expect, beforeAll, afterAll, afterEach, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import neo4j, { type Driver } from 'neo4j-driver'

const h = vi.hoisted(() => ({ liveSessions: [] as string[] }))
vi.mock('@/lib/prisma', () => ({
  default: { conversation: { findMany: async () => h.liveSessions.map(sessionId => ({ sessionId })) } },
}))

import {
  CHAIN_DELETE_QUERY, DECIDE_AND_DELETE_QUERY, LOCK_CHAIN_QUERY,
  deleteSessionGraphWithAgentVulnerabilities, previewSessionAgentVulnerabilities,
  type SessionGraphDeleteOutcome,
} from './sessionDelete'
import { reconcileOrphanChains } from '@/app/api/graph/liveRead'

const URI = process.env.NEO4J_URI || 'bolt://localhost:7687'
const USER = process.env.NEO4J_USER || 'neo4j'
const PASSWORD = process.env.NEO4J_PASSWORD || ''
const OWNER = 'owner-av-it'
const OTHER_OWNER = 'owner-av-other'
const REPO = join(__dirname, '../../../..')

let driver: Driver | undefined
let alive = false
const seeded: string[] = []

const GUARD_QUERY = (() => {
  const src = readFileSync(join(REPO, 'graph_db/agent_vulnerability.py'), 'utf8')
  const m = src.match(/^GUARD_QUERY = """\n([\s\S]*?)"""/m)
  if (!m) throw new Error('GUARD_QUERY not found in graph_db/agent_vulnerability.py')
  return m[1]
})()

/** graph_db/schema.py build_constraints, over the declaration it reads (graph_db/schema_keys.py). */
function productionConstraints(): string[] {
  const src = readFileSync(join(REPO, 'graph_db/schema_keys.py'), 'utf8')
  const out: string[] = []
  const entry = /"label":\s*"(\w+)",\s*"constraint":\s*"(\w+)",\s*"var":\s*"(\w+)",\s*"key_properties":\s*\[([^\]]*)\]/g
  for (const [, label, name, v, keys] of src.matchAll(entry)) {
    const props = [...keys.matchAll(/"(\w+)"/g)].map(k => `${v}.${k[1]}`)
    const inner = props.length > 1 ? `(${props.join(', ')})` : props[0]
    out.push(`CREATE CONSTRAINT ${name} IF NOT EXISTS FOR (${v}:${label}) REQUIRE ${inner} IS UNIQUE`)
  }
  return out
}

beforeAll(async () => {
  if (!PASSWORD) return
  try {
    driver = neo4j.driver(URI, neo4j.auth.basic(USER, PASSWORD))
    await driver.verifyConnectivity()
  } catch {
    alive = false
    return
  }
  const constraints = productionConstraints()
  // Guards the parse: a declaration it stopped reading would leave the chain ids unconstrained.
  expect(constraints).toContain('CREATE CONSTRAINT attack_chain_id IF NOT EXISTS FOR (ac:AttackChain) REQUIRE ac.chain_id IS UNIQUE')
  expect(constraints.length).toBeGreaterThan(30)
  const s = driver.session()
  try {
    for (const ddl of constraints) await s.run(ddl)
  } finally {
    await s.close()
  }
  alive = true
}, 120_000)

afterEach(async () => {
  if (!alive) return
  const s = driver!.session()
  try {
    await s.run('MATCH (n) WHERE n.project_id IN $pids DETACH DELETE n', { pids: seeded.splice(0) })
  } finally {
    await s.close()
  }
})

afterAll(async () => { await driver?.close() })

async function run(query: string, params: Record<string, unknown> = {}) {
  const s = driver!.session()
  try {
    return (await s.run(query, params)).records
  } finally {
    await s.close()
  }
}

/**
 * Chain A (the session deleted) evidences six agent vulnerabilities; chain B (another live session)
 * also evidences one of them. A recon finding chain A CONFIRMS and a BaseURL parent complete it. Another
 * tenant in the same project id holds a vulnerability with the same id, evidenced by a ChainFinding that
 * names chain A's id (chain ids are unique on AttackChain only), so a pattern without the tenant would
 * reach it.
 */
async function seed(): Promise<{ pid: string; key: { chainId: string; userId: string; projectId: string } }> {
  const pid = `av-it-${Math.random().toString(36).slice(2, 10)}`
  seeded.push(pid)
  await run(`
    WITH $uid AS uid, $pid AS pid
    CREATE (:AttackChain {chain_id: 'chain-A', user_id: uid, project_id: pid})
    CREATE (:AttackChain {chain_id: 'chain-B', user_id: uid, project_id: pid})
    CREATE (:ChainStep {step_id: 'sA1', chain_id: 'chain-A', user_id: uid, project_id: pid})
    CREATE (:ChainStep {step_id: 'sA2', chain_id: 'chain-A', user_id: uid, project_id: pid})
    CREATE (b:BaseURL {url: 'https://app.example.test', user_id: uid, project_id: pid})
    CREATE (recon:Vulnerability {id: 'nuclei-1', source: 'nuclei', user_id: uid, project_id: pid})
    WITH uid, pid, b, recon
    UNWIND [
      {cf: 'cfA1', v: 'agent-excl', sev: 'high', extra: 'none'},
      {cf: 'cfA2', v: 'agent-shared', sev: 'medium', extra: 'none'},
      {cf: 'cfA3', v: 'agent-human', sev: 'low', extra: 'human'},
      {cf: 'cfA4', v: 'agent-muted', sev: 'low', extra: 'muted'},
      {cf: 'cfA5', v: 'agent-fix', sev: 'low', extra: 'none'},
      {cf: 'cfA6', v: 'agent-rulemuted', sev: 'critical', extra: 'rule'}
    ] AS row
    CREATE (cf:ChainFinding {finding_id: row.cf, chain_id: 'chain-A', user_id: uid, project_id: pid})
    CREATE (v:Vulnerability {id: row.v, source: 'agent', type: 'agent_finding', name: row.v,
                             severity: row.sev, host: 'app.example.test', user_id: uid, project_id: pid})
    CREATE (cf)-[:EVIDENCES]->(v)
    CREATE (b)-[:HAS_VULNERABILITY]->(v)
    FOREACH (_ IN CASE WHEN row.extra = 'human' THEN [1] ELSE [] END | SET v.triage_source = 'human')
    FOREACH (_ IN CASE WHEN row.extra = 'muted' THEN [1] ELSE [] END | SET v:Muted, v.muted_by = uid)
    FOREACH (_ IN CASE WHEN row.extra = 'rule' THEN [1] ELSE [] END | SET v:Muted, v.muted_by = 'rule:r1')
    FOREACH (_ IN CASE WHEN row.cf = 'cfA1' THEN [1] ELSE [] END | CREATE (cf)-[:CONFIRMS]->(recon))
  `, { uid: OWNER, pid })
  await run(`
    MATCH (v:Vulnerability {id: 'agent-shared', user_id: $uid, project_id: $pid})
    CREATE (:ChainFinding {finding_id: 'cfB1', chain_id: 'chain-B', user_id: $uid, project_id: $pid})-[:EVIDENCES]->(v)
  `, { uid: OWNER, pid })
  await run(`
    CREATE (:AttackChain {chain_id: 'chain-X', user_id: $other, project_id: $pid})
    CREATE (:ChainFinding {finding_id: 'cfX', chain_id: 'chain-A', user_id: $other, project_id: $pid})
           -[:EVIDENCES]->(:Vulnerability {id: 'agent-excl', source: 'agent', user_id: $other, project_id: $pid})
  `, { other: OTHER_OWNER, pid })
  return { pid, key: { chainId: 'chain-A', userId: OWNER, projectId: pid } }
}

const agentIds = async (uid: string, pid: string) =>
  (await run(`MATCH (v:Vulnerability {source: 'agent', user_id: $uid, project_id: $pid}) RETURN v.id AS id ORDER BY id`, { uid, pid }))
    .map(r => r.get('id') as string)

const chainNodes = async (uid: string, pid: string, chainId: string) =>
  (await run(`MATCH (n {chain_id: $chainId, user_id: $uid, project_id: $pid}) RETURN count(n) AS c`, { uid, pid, chainId }))[0]
    .get('c').toNumber()

const sorted = (o: SessionGraphDeleteOutcome) => ({
  deleted: [...o.deleted].sort(), keptShared: [...o.keptShared].sort(), keptProtected: [...o.keptProtected].sort(),
})

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

describe.skipIf(!PASSWORD)('the session delete on a real Neo4j', () => {
  test('the preview: counts, the deletable rows most severe first, the chain size', { timeout: 60_000 }, async (ctx) => {
    if (!alive) ctx.skip()
    const { key } = await seed()
    const session = driver!.session({ defaultAccessMode: neo4j.session.READ })
    try {
      const preview = await previewSessionAgentVulnerabilities(session, key, ['agent-fix', 'unrelated-id'])
      expect(preview).toEqual({
        chain: { steps: 2, findings: 6 },
        agentVulnerabilities: {
          total: 6, exclusive: 5, shared: 1, protected: 3, deletable: 2,
          rows: [
            { id: 'agent-rulemuted', name: 'agent-rulemuted', severity: 'critical', host: 'app.example.test' },
            { id: 'agent-excl', name: 'agent-excl', severity: 'high', host: 'app.example.test' },
          ],
        },
      })
    } finally {
      await session.close()
    }
  })

  test('a session with no agent vulnerabilities: zero everywhere, one row of counts', async (ctx) => {
    if (!alive) ctx.skip()
    const { key } = await seed()
    const session = driver!.session()
    try {
      const preview = await previewSessionAgentVulnerabilities(session, { ...key, chainId: 'chain-none' }, [])
      expect(preview).toEqual({
        chain: { steps: 0, findings: 0 },
        agentVulnerabilities: { total: 0, exclusive: 0, shared: 0, protected: 0, deletable: 0, rows: [] },
      })
    } finally {
      await session.close()
    }
  })

  test('delete mode: only the exclusive, untouched ones go; the chain goes; every other node stays', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const session = driver!.session()
    try {
      expect(sorted(await deleteSessionGraphWithAgentVulnerabilities(session, key, ['agent-fix']))).toEqual({
        deleted: ['agent-excl', 'agent-rulemuted'],
        keptShared: ['agent-shared'],
        keptProtected: ['agent-fix', 'agent-human', 'agent-muted'],
      })
    } finally {
      await session.close()
    }
    expect(await agentIds(OWNER, pid)).toEqual(['agent-fix', 'agent-human', 'agent-muted', 'agent-shared'])
    expect(await chainNodes(OWNER, pid, 'chain-A')).toBe(0)
    expect(await chainNodes(OWNER, pid, 'chain-B')).toBe(2)
    const shared = await run(`MATCH (:ChainFinding {finding_id: 'cfB1', user_id: $uid, project_id: $pid})-[:EVIDENCES]->(v) RETURN v.id AS id`, { uid: OWNER, pid })
    expect(shared.map(r => r.get('id'))).toEqual(['agent-shared'])
    expect((await run(`MATCH (n {user_id: $uid, project_id: $pid}) WHERE n:BaseURL OR n.source = 'nuclei' RETURN count(n) AS c`, { uid: OWNER, pid }))[0].get('c').toNumber()).toBe(2)
    // The other tenant's ChainFinding naming chain A's id, and its vulnerability with the same id, are untouched.
    expect(await agentIds(OTHER_OWNER, pid)).toEqual(['agent-excl'])
    expect(await chainNodes(OTHER_OWNER, pid, 'chain-A')).toBe(1)
    expect(await chainNodes(OTHER_OWNER, pid, 'chain-X')).toBe(1)
    // The lock properties are removed in the same statement that set them.
    expect((await run(`MATCH (n {project_id: $pid}) WHERE n._prune_lock IS NOT NULL OR n._agent_lock IS NOT NULL RETURN count(n) AS c`, { pid }))[0].get('c').toNumber()).toBe(0)
  })

  test('delete mode on a session with nothing to delete: one outcome row, nothing kept or deleted', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const session = driver!.session()
    try {
      const outcome = await deleteSessionGraphWithAgentVulnerabilities(session, { ...key, chainId: 'chain-none' }, [])
      expect(outcome).toEqual({ deleted: [], keptShared: [], keptProtected: [] })
    } finally {
      await session.close()
    }
    expect((await agentIds(OWNER, pid)).length).toBe(6)
  })

  test('the audit hook failing before the commit rolls the graph back: nothing deleted', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const session = driver!.session()
    const decided: SessionGraphDeleteOutcome[] = []
    try {
      await expect(deleteSessionGraphWithAgentVulnerabilities(session, key, ['agent-fix'], async (outcome) => {
        decided.push(outcome)
        throw Object.assign(new Error('audit insert failed'), { code: 'P2010' })
      })).rejects.toMatchObject({ code: 'P2010' })
    } finally {
      await session.close()
    }
    expect(decided.map(sorted)[0].deleted).toEqual(['agent-excl', 'agent-rulemuted'])
    expect((await agentIds(OWNER, pid)).length).toBe(6)
    expect(await chainNodes(OWNER, pid, 'chain-A')).toBe(9)
  })

  test('two deletes of one session at once: the second waits on the chain lock and finds nothing to delete', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const first = driver!.session()
    const second = driver!.session()
    const audited: string[][] = []
    let release!: () => void
    let reached!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const firstDecided = new Promise<void>(resolve => { reached = resolve })
    let secondDone = false
    try {
      const a = deleteSessionGraphWithAgentVulnerabilities(first, key, ['agent-fix'], async (outcome) => {
        if (outcome.deleted.length) audited.push(outcome.deleted)
        reached()
        await gate
      })
      await firstDecided
      const b = deleteSessionGraphWithAgentVulnerabilities(second, key, ['agent-fix'], async (outcome) => {
        if (outcome.deleted.length) audited.push(outcome.deleted)
      }).finally(() => { secondDone = true })
      await pause(400)
      // The first still holds the chain lock, uncommitted: the second has not got past it.
      expect(secondDone).toBe(false)
      release()
      const [outA, outB] = await Promise.all([a, b])
      expect(sorted(outA).deleted).toEqual(['agent-excl', 'agent-rulemuted'])
      expect(outB).toEqual({ deleted: [], keptShared: [], keptProtected: [] })
      expect(audited).toHaveLength(1)
    } finally {
      await first.close()
      await second.close()
    }
    expect(await agentIds(OWNER, pid)).toEqual(['agent-fix', 'agent-human', 'agent-muted', 'agent-shared'])
  })

  test('keep mode (the chain delete alone): every agent vulnerability stays, its chain evidence goes', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    await run(CHAIN_DELETE_QUERY, key)
    expect((await agentIds(OWNER, pid)).length).toBe(6)
    expect(await chainNodes(OWNER, pid, 'chain-A')).toBe(0)
    const evidenced = await run(`MATCH (cf:ChainFinding {user_id: $uid, project_id: $pid})-[:EVIDENCES]->(v) RETURN cf.chain_id AS c`, { uid: OWNER, pid })
    expect(evidenced.map(r => r.get('c'))).toEqual(['chain-B'])
  })

  test('the orphan reconcile of the graph read keeps agent vulnerabilities', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid } = await seed()
    h.liveSessions = ['chain-B']
    const session = driver!.session()
    try {
      await reconcileOrphanChains(session as never, pid)
    } finally {
      await session.close()
    }
    expect(await chainNodes(OWNER, pid, 'chain-A')).toBe(0)
    expect(await chainNodes(OWNER, pid, 'chain-B')).toBe(2)
    expect((await agentIds(OWNER, pid)).length).toBe(6)
  })

  test('a promotion queued behind the delete finds no chain finding and writes nothing', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const deleting = driver!.session()
    const promoting = driver!.session()
    const tx = deleting.beginTransaction()
    try {
      await tx.run(LOCK_CHAIN_QUERY, key)
      await tx.run(DECIDE_AND_DELETE_QUERY, { ...key, fixItemFindingIds: [] })
      await tx.run(CHAIN_DELETE_QUERY, key)

      // The promotion matched the chain before the delete committed and now waits on its lock.
      const promotion = promoting.executeWrite(async ptx => {
        const guard = await ptx.run(GUARD_QUERY, { chain_id: 'chain-A', finding_id: 'cfA1', uid: OWNER, pid })
        if (!guard.records[0]?.get('ok')?.toNumber()) return 'chain_gone'
        await ptx.run(`MERGE (v:Vulnerability {id: 'agent-late', user_id: $uid, project_id: $pid}) ON CREATE SET v.source = 'agent'`, { uid: OWNER, pid })
        return 'promoted'
      }, { timeout: 20_000 })
      await pause(400)
      await tx.commit()
      expect(await promotion).toBe('chain_gone')
    } finally {
      await tx.close().catch(() => {})
      await deleting.close()
      await promoting.close()
    }
    expect(await agentIds(OWNER, pid)).not.toContain('agent-late')
    expect(await chainNodes(OWNER, pid, 'chain-A')).toBe(0)
  })

  test('a promotion holding the chain lock commits first: the delete waits, then decides its new vulnerability too', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const promoting = driver!.session()
    const deleting = driver!.session()
    const ptx = promoting.beginTransaction()
    try {
      const guard = await ptx.run(GUARD_QUERY, { chain_id: 'chain-A', finding_id: 'cfA1', uid: OWNER, pid })
      expect(guard.records[0].get('ok').toNumber()).toBe(1)
      await ptx.run(`
        MATCH (cf:ChainFinding {finding_id: 'cfA1', user_id: $uid, project_id: $pid})
        MERGE (v:Vulnerability {id: 'agent-new', user_id: $uid, project_id: $pid}) ON CREATE SET v.source = 'agent'
        MERGE (cf)-[:EVIDENCES]->(v)`, { uid: OWNER, pid })

      // Without the chain lock first, the delete would read before this commit and leave agent-new with no evidence.
      const deletion = deleteSessionGraphWithAgentVulnerabilities(deleting, key, ['agent-fix'])
      await pause(400)
      await ptx.commit()
      expect(sorted(await deletion).deleted).toEqual(['agent-excl', 'agent-new', 'agent-rulemuted'])
    } finally {
      await ptx.close().catch(() => {})
      await promoting.close()
      await deleting.close()
    }
    expect(await agentIds(OWNER, pid)).not.toContain('agent-new')
  })

  test('a promotion after the delete finds no chain and writes nothing', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    const session = driver!.session()
    try {
      await deleteSessionGraphWithAgentVulnerabilities(session, key, [])
      const guard = await session.run(GUARD_QUERY, { chain_id: 'chain-A', finding_id: 'cfA1', uid: OWNER, pid })
      expect(guard.records[0].get('ok').toNumber()).toBe(0)
    } finally {
      await session.close()
    }
  })

  test('a promotion that committed first is seen: its other session keeps the vulnerability', async (ctx) => {
    if (!alive) ctx.skip()
    const { pid, key } = await seed()
    await run(`
      MATCH (v:Vulnerability {id: 'agent-excl', user_id: $uid, project_id: $pid})
      CREATE (:ChainFinding {finding_id: 'cfB2', chain_id: 'chain-B', user_id: $uid, project_id: $pid})-[:EVIDENCES]->(v)
    `, { uid: OWNER, pid })
    const session = driver!.session()
    try {
      const outcome = sorted(await deleteSessionGraphWithAgentVulnerabilities(session, key, ['agent-fix']))
      expect(outcome.deleted).toEqual(['agent-rulemuted'])
      expect(outcome.keptShared).toEqual(['agent-excl', 'agent-shared'])
    } finally {
      await session.close()
    }
    expect(await agentIds(OWNER, pid)).toContain('agent-excl')
  })
})
