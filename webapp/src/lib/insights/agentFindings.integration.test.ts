/** @vitest-environment node */
/**
 * L4, real Neo4j: the RedAmon agent's own findings (`Vulnerability {source:
 * 'agent'}`) through the Insights and report reads, over one synthetic
 * project and a second tenant:
 *   - Insights: "N found by the RedAmon agent" counts the reportable ones; a
 *     host_gone finding the run marked gone counts as excluded; the proof card
 *     names the agent arm; Chains count `promoted` and each chain's board
 *     findings, and a produced finding shows what it is on the board as;
 *   - report: an agent finding with a FOUND_AT endpoint is "RedAmon agent",
 *     never "DAST"; an exploit success names its board finding; the top chain
 *     findings leave out the ones on the board, and the counts say how many;
 *   - a muted, resolved or other tenant's finding is on no board count.
 *
 * Skipped unless a Neo4j answers. To run it:
 *   NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=... \
 *     npx vitest run src/lib/insights/agentFindings.integration.test.ts
 */
import { describe, test, expect, beforeAll, afterAll, vi } from 'vitest'
import neo4j, { type Driver, type Session } from 'neo4j-driver'

vi.mock('@/lib/prisma', () => ({
  default: {
    triageRun: { findUnique: async () => null, findFirst: async () => null, findMany: async () => [], updateMany: async () => ({}) },
    project: {
      findUnique: async () => ({ ipMode: false, ipHostnameMode: null, ipHostnameInclude: [], ipHostnameExclude: [] }),
      // gatherReportData's project row: the exploit-count project, owned by the fixture's owner.
      findUniqueOrThrow: async ({ where }: { where: { id: string } }) => ({
        id: where.id, userId: where.id.startsWith('AGV_EXPL_') ? `agv-owner-${where.id.slice('AGV_EXPL_'.length)}` : 'unused',
        name: 'synthetic', targetDomain: 'example.test', targetIps: [], domainBatchGroups: null, stealthMode: false,
        roeDocumentName: null, roeParsedJson: null,
      }),
    },
    remediation: { findMany: async () => [] },
    scanJob: { findFirst: async () => null },
    conversation: { findMany: async () => [] },
    fireteam: { findMany: async () => [] },
  },
}))

import { readSummary } from './summary'
import { readChains } from './chains'
import { readProofEvidence } from './cves'
import {
  gatherReportData, queryAttackChains, queryVulnerabilities, type AttackChainSummary, type ExploitSuccess, type VulnFinding,
} from '@/lib/report/reportData'
import { dedupedExploitCount } from '@/lib/report/agentFindings'
import { queryDispositionSummary } from '@/lib/triage/disposition'

const URI = process.env.NEO4J_URI || 'bolt://localhost:7687'
const USER = process.env.NEO4J_USER || 'neo4j'
const PASSWORD = process.env.NEO4J_PASSWORD || ''

const run = Math.random().toString(36).slice(2, 10)
const ids = {
  uid: `agv-owner-${run}`, pid: `AGV_LIVE_${run}`, otherUid: `agv-other-${run}`, otherPid: `AGV_OTHER_${run}`,
  chainId: `chain-agv-${run}`, cve: `CVE-2099-AGV${run.toUpperCase()}`,
}
const keys = { pid: ids.pid, uid: ids.uid }
/** A second project of the same owner, for "Confirmed Exploits" alone. */
const EXPL_PID = `AGV_EXPL_${run}`
const OWNER_ACCESS = { level: 'owner' as const, toggles: { rawData: true } }

let driver: Driver | undefined
let session: Session | undefined
let alive = false

async function seed(s: Session) {
  await s.run(`
    CREATE (d:Domain {name: 'example.test', user_id: $uid, project_id: $pid})
    CREATE (bu:BaseURL {url: 'https://app.example.test', user_id: $uid, project_id: $pid})
    CREATE (e:Endpoint {path: '/orders/42', method: 'POST', baseurl: 'https://app.example.test', user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_ENDPOINT]->(e)
    CREATE (v1:Vulnerability {id: 'agent-v1', source: 'agent', type: 'agent_finding', name: 'SQL injection in id',
      severity: 'critical', category: 'sqli', host: 'app.example.test', matched_at: 'https://app.example.test/orders/42',
      agent_proven: true, agent_proof_type: 'exploit_success', agent_parameter: 'id', agent_http_method: 'POST',
      agent_anchor_state: 'exact', agent_anchor_label: 'BaseURL', agent_observations: 2, cve_ids: [$cve],
      triage_run_id: 'run-1', triage_tier: 'T1', triage_tier_rule: 'proven', triage_disposition: 'reportable',
      triage_priority_score: 99.0, user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_VULNERABILITY]->(v1), (v1)-[:FOUND_AT]->(e)
    CREATE (v2:Vulnerability {id: 'agent-v2', source: 'agent', type: 'agent_finding', name: 'Reflected XSS in q',
      severity: 'medium', category: 'xss', host: 'app.example.test', agent_proven: false, agent_anchor_state: 'exact',
      agent_anchor_label: 'BaseURL', user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_VULNERABILITY]->(v2)
    CREATE (v3:Vulnerability {id: 'agent-v3', source: 'agent', type: 'agent_finding', name: 'Old host finding',
      severity: 'high', category: 'rce', host: 'gone.example.test', agent_proven: false, agent_anchor_state: 'host_gone',
      agent_anchor_label: 'Domain', triage_run_id: 'run-1', triage_state: 'gone', user_id: $uid, project_id: $pid})
    CREATE (d)-[:HAS_VULNERABILITY]->(v3)
    CREATE (v4:Vulnerability:Muted {id: 'agent-v4', source: 'agent', type: 'agent_finding', name: 'Muted claim',
      severity: 'low', category: 'info_disclosure', muted: true, user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_VULNERABILITY]->(v4)
    CREATE (s1:Vulnerability {id: 'nuc-1', source: 'nuclei', name: 'Nuclei finding', severity: 'high', user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_VULNERABILITY]->(s1), (s1)-[:FOUND_AT]->(e)
    CREATE (ac:AttackChain {chain_id: $chain, title: 'Chat one', status: 'completed', user_id: $uid, project_id: $pid})
    CREATE (st:ChainStep {chain_id: $chain, iteration: 1, success: true, tool_name: 'execute_curl', user_id: $uid, project_id: $pid})
    CREATE (ac)-[:HAS_STEP]->(st)
    CREATE (cf1:ChainFinding {chain_id: $chain, finding_type: 'exploit_success', title: 'Dumped the orders table', severity: 'critical', confidence: 90, user_id: $uid, project_id: $pid})
    CREATE (cf2:ChainFinding {chain_id: $chain, finding_type: 'vulnerability_confirmed', title: 'XSS seen', severity: 'medium', confidence: 80, user_id: $uid, project_id: $pid})
    CREATE (cf3:ChainFinding {chain_id: $chain, finding_type: 'information_disclosure', title: 'A server banner', severity: 'info', user_id: $uid, project_id: $pid})
    CREATE (cf4:ChainFinding {chain_id: $chain, finding_type: 'vulnerability_confirmed', title: 'Muted sighting', severity: 'low', user_id: $uid, project_id: $pid})
    CREATE (cf5:ChainFinding {chain_id: $chain, finding_type: 'vulnerability_confirmed', title: 'Confirms nuclei', severity: 'high', confidence: 90, user_id: $uid, project_id: $pid})
    CREATE (cf6:ChainFinding {chain_id: $chain, finding_type: 'vulnerability_confirmed', title: 'Gone host sighting', severity: 'high', user_id: $uid, project_id: $pid})
    CREATE (cf7:ChainFinding {chain_id: $chain, finding_type: 'exploit_success', title: 'Exploited the nuclei finding', severity: 'high', confidence: 90, user_id: $uid, project_id: $pid})
    CREATE (st)-[:PRODUCED]->(cf1), (st)-[:PRODUCED]->(cf2), (st)-[:PRODUCED]->(cf3),
           (st)-[:PRODUCED]->(cf4), (st)-[:PRODUCED]->(cf5), (st)-[:PRODUCED]->(cf6), (st)-[:PRODUCED]->(cf7)
    CREATE (cf1)-[:EVIDENCES]->(v1), (cf2)-[:EVIDENCES]->(v2), (cf4)-[:EVIDENCES]->(v4), (cf6)-[:EVIDENCES]->(v3)
    CREATE (cf5)-[:CONFIRMS]->(s1), (cf7)-[:CONFIRMS]->(s1)
  `, { uid: ids.uid, pid: ids.pid, chain: ids.chainId, cve: ids.cve })
  // A second tenant whose chain shares the chain id: none of it reaches this project's numbers.
  await s.run(`
    CREATE (ov:Vulnerability {id: 'agent-v1', source: 'agent', type: 'agent_finding', name: 'Other tenant finding',
      severity: 'critical', agent_proven: true, user_id: $ouid, project_id: $opid})
    CREATE (oac:AttackChain {chain_id: $chain, title: 'Other chat', status: 'completed', user_id: $ouid, project_id: $opid})
    CREATE (ocf:ChainFinding {chain_id: $chain, finding_type: 'exploit_success', title: 'Other sighting', user_id: $ouid, project_id: $opid})
    CREATE (ocf)-[:EVIDENCES]->(ov)
  `, { ouid: ids.otherUid, opid: ids.otherPid, chain: ids.chainId })
}

/**
 * "Confirmed Exploits": a GVM exploit, a demonstrated agent finding, and eight
 * chain exploit successes, each tied to something different. Each line says
 * what the success adds.
 */
async function seedExploits(s: Session) {
  await s.run(`
    CREATE (bu:BaseURL {url: 'https://shop.example.test', user_id: $uid, project_id: $pid})
    CREATE (g1:ExploitGvm {id: 'gvm-1', name: 'GVM exploit', severity: 'critical', cvss_score: 9.8, user_id: $uid, project_id: $pid})
    CREATE (a1:Vulnerability {id: 'agent-x1', source: 'agent', name: 'Demonstrated RCE', severity: 'critical',
      agent_proven: true, user_id: $uid, project_id: $pid})
    CREATE (a2:Vulnerability {id: 'agent-x2', source: 'agent', name: 'Rejected claim', severity: 'high', agent_proven: false,
      agent_confidence: 60, triage_status: 'likely_noise', triage_source: 'human', user_id: $uid, project_id: $pid})
    CREATE (a3:Vulnerability {id: 'agent-x3', source: 'agent', name: 'Resolved claim', severity: 'high', agent_proven: false,
      agent_confidence: 50, triage_run_id: 'run-1', triage_state: 'fixed', user_id: $uid, project_id: $pid})
    CREATE (a4:Vulnerability {id: 'agent-x4', source: 'agent', name: 'Standing claim', severity: 'medium', agent_proven: false,
      user_id: $uid, project_id: $pid})
    CREATE (n1:Vulnerability {id: 'nuc-x1', source: 'nuclei', name: 'Standing nuclei', severity: 'high', user_id: $uid, project_id: $pid})
    CREATE (n2:Vulnerability {id: 'nuc-x2', source: 'nuclei', name: 'Rejected nuclei', severity: 'high',
      triage_status: 'likely_noise', triage_source: 'human', user_id: $uid, project_id: $pid})
    CREATE (bu)-[:HAS_VULNERABILITY]->(a1), (bu)-[:HAS_VULNERABILITY]->(a2), (bu)-[:HAS_VULNERABILITY]->(a3),
           (bu)-[:HAS_VULNERABILITY]->(a4), (bu)-[:HAS_VULNERABILITY]->(n1), (bu)-[:HAS_VULNERABILITY]->(n2)
    CREATE (ac:AttackChain {chain_id: $chain, title: 'Exploits', status: 'completed', user_id: $uid, project_id: $pid})
    CREATE (st:ChainStep {chain_id: $chain, iteration: 1, success: true, user_id: $uid, project_id: $pid})
    CREATE (ac)-[:HAS_STEP]->(st)
    WITH st, g1, a1, a2, a3, a4, n1, n2
    UNWIND [
      ['e1', a1, 'EVIDENCES'], ['e2', a2, 'EVIDENCES'], ['e3', a3, 'EVIDENCES'], ['e4', a4, 'EVIDENCES'],
      ['e5', n2, 'CONFIRMS'], ['e6', n1, 'CONFIRMS'], ['e7', g1, 'CONFIRMS'], ['e8', null, null]
    ] AS row
    WITH st, row[0] AS title, row[1] AS target, row[2] AS rel
    CREATE (e:ChainFinding {chain_id: $chain, finding_type: 'exploit_success', title: title, severity: 'high',
      confidence: 90, user_id: $uid, project_id: $pid})
    CREATE (st)-[:PRODUCED]->(e)
    FOREACH (_ IN CASE WHEN rel = 'EVIDENCES' THEN [1] ELSE [] END | CREATE (e)-[:EVIDENCES]->(target))
    FOREACH (_ IN CASE WHEN rel = 'CONFIRMS' THEN [1] ELSE [] END | CREATE (e)-[:CONFIRMS]->(target))
  `, { uid: ids.uid, pid: EXPL_PID, chain: `${ids.chainId}-expl` })
}

beforeAll(async () => {
  if (!PASSWORD) return
  try {
    driver = neo4j.driver(URI, neo4j.auth.basic(USER, PASSWORD))
    session = driver.session()
    await session.run('RETURN 1')
    await seed(session)
    await seedExploits(session)
    alive = true
  } catch (e) {
    console.warn('[agent findings live] no Neo4j:', (e as Error).message)
    alive = false
  }
}, 60_000)

afterAll(async () => {
  if (session) {
    await session.run('MATCH (n) WHERE n.project_id IN $pids DETACH DELETE n', { pids: [ids.pid, ids.otherPid, EXPL_PID] })
    await session.close()
  }
  if (driver) await driver.close()
  const { getDriver } = await import('@/app/api/graph/neo4j')
  await getDriver().close().catch(() => {})
})

describe('Insights', () => {
  test('"found by the RedAmon agent" counts the reportable ones; a host_gone finding marked gone is excluded', async (ctx) => {
    if (!alive) ctx.skip()
    const s = await readSummary(keys, { boardRead: true, access: OWNER_ACCESS })
    // v1, v2, v3 are counted; v4 is muted. Only v1 is reportable.
    expect(s.agentFindings).toEqual({ total: 3, reportable: 1 })
    expect(s.disposition).toMatchObject({ reportable: 1, excluded: 1 })
    const d = await queryDispositionSummary(session!, ids.pid, ids.uid)
    expect(d).toMatchObject({ reportable: 1, candidate: 2, excluded: 1 })
  })

  test('the proof card names the agent arm and its proof type', async (ctx) => {
    if (!alive) ctx.skip()
    const evidence = await readProofEvidence(session!, keys)
    const agent = evidence.find(e => e.findingId === 'agent-v1')!
    expect(agent.kind).toBe('RedAmon agent')
    expect(agent.text).toBe('Demonstrated by the RedAmon agent (exploit success)')
    expect(agent.cves).toContain(ids.cve)
  })

  test('Chains count the promoted findings, per chain and in all, and name each produced finding\'s board row', async (ctx) => {
    if (!alive) ctx.skip()
    const c = await readChains(keys, OWNER_ACCESS, ids.chainId)
    // v1 and v2: v3 is resolved, v4 muted, and the other tenant's never matches.
    expect(c.kpis.promoted).toBe(2)
    expect(c.kpis).toMatchObject({ confirms: 1, confirmsProof: 1 })
    expect(c.chains.find(ch => ch.chainId === ids.chainId)!.boardFindings).toBe(2)
    const board = Object.fromEntries(c.chainFindings!.map(f => [f.title, f.board]))
    expect(board).toEqual({
      'Dumped the orders table': 'SQL injection in id', 'XSS seen': 'Reflected XSS in q', 'A server banner': null,
      'Muted sighting': null, 'Confirms nuclei': null, 'Gone host sighting': null, 'Exploited the nuclei finding': null,
    })
  })
})

describe('the report', () => {
  test('an agent finding with a FOUND_AT endpoint is "RedAmon agent", a scanner one "DAST"; resolved and muted are out', async (ctx) => {
    if (!alive) ctx.skip()
    const v = await queryVulnerabilities(session!, ids.pid)
    const findings: VulnFinding[] = v.findings
    const byName = Object.fromEntries(findings.map(f => [f.name, f]))
    expect(byName['SQL injection in id']).toMatchObject({
      findingSource: 'RedAmon agent', agentProven: true, agentParameter: 'id', agentHttpMethod: 'POST', cveIds: [ids.cve],
    })
    expect(byName['Reflected XSS in q']).toMatchObject({ findingSource: 'RedAmon agent', agentProven: false })
    expect(byName['Nuclei finding'].findingSource).toBe('DAST')
    expect(byName['Old host finding']).toBeUndefined()
    expect(byName['Muted claim']).toBeUndefined()
    // One row per finding: the single-parent rule holds through the report's joins.
    expect(findings.filter(f => f.name === 'SQL injection in id')).toHaveLength(1)
  })

  test('chains: board findings, "on the board as", and top findings without the ones on the board', async (ctx) => {
    if (!alive) ctx.skip()
    const a = await queryAttackChains(session!, ids.pid, ids.uid)
    const chains: AttackChainSummary[] = a.chains
    expect(chains.find(ch => ch.title === 'Chat one')!.boardFindings).toBe(2)
    const byTitle = Object.fromEntries(a.exploitSuccesses.map((e: ExploitSuccess) => [e.title, e]))
    expect(byTitle['Dumped the orders table']).toMatchObject({
      boardFinding: 'SQL injection in id', onBoard: true, confirms: false, countedElsewhere: true,
    })
    // Confirming a scanner finding puts it on the board but in no other exploit count.
    expect(byTitle['Exploited the nuclei finding']).toMatchObject({
      boardFinding: null, onBoard: true, confirms: true, countedElsewhere: false,
    })
    expect(a.topFindings.map((f: { title: string }) => f.title)).toEqual(['A server banner'])
    expect(a.totalChainFindings).toBe(7)
    // cf1, cf2 on the board as v1, v2; cf5, cf7 confirm nuclei; cf4 (muted v4) and cf6 (resolved v3) dismissed.
    expect(a.promotedChainFindings).toBe(2)
    expect(a.confirmingChainFindings).toBe(2)
    expect(a.dismissedChainFindings).toBe(2)
    expect(a.boardFindings).toBe(2)
  })

  test('each demonstrated exploit counts once: the promoted success is v1, the nuclei-confirming one itself', async (ctx) => {
    if (!alive) ctx.skip()
    const a = await queryAttackChains(session!, ids.pid, ids.uid)
    const v = await queryVulnerabilities(session!, ids.pid)
    const proven = (v.findings as VulnFinding[]).filter(f => f.source === 'agent' && f.agentProven).length
    expect(proven).toBe(1)
    expect(dedupedExploitCount(0, proven, a.exploitSuccesses)).toBe(2)
  })

  test('the report and Insights agree on what the chains put on the board', async (ctx) => {
    if (!alive) ctx.skip()
    const report = await queryAttackChains(session!, ids.pid, ids.uid)
    const insights = await readChains(keys, OWNER_ACCESS, ids.chainId)
    expect(report.boardFindings).toBe(insights.kpis.promoted)
    const reportChain = (report.chains as AttackChainSummary[]).find(ch => ch.title === 'Chat one')!
    const insightsChain = insights.chains.find(ch => ch.chainId === ids.chainId)!
    expect(reportChain.boardFindings).toBe(insightsChain.boardFindings)
    // The report's board name is the one Insights shows for the same sighting.
    const named = (report.exploitSuccesses as ExploitSuccess[]).filter(e => e.boardFinding).map(e => e.boardFinding)
    const insightsNamed = insights.chainFindings!.filter(f => f.type === 'exploit_success' && f.board).map(f => f.board)
    expect(named).toEqual(insightsNamed)
  })
})

describe('"Confirmed Exploits" on a real graph', () => {
  test('each exploit once; a success tied to a finding a person dismissed or a run resolved adds nothing', async (ctx) => {
    if (!alive) ctx.skip()
    const a = await queryAttackChains(session!, EXPL_PID, ids.uid)
    const counted = Object.fromEntries((a.exploitSuccesses as ExploitSuccess[]).map(e => [e.title, e.countedElsewhere !== true]))
    expect(counted).toEqual({
      e1: false, // the demonstrated agent finding: that count holds it
      e2: false, // an undemonstrated claim a person marked false
      e3: false, // an undemonstrated claim a run resolved
      e4: true,  // a standing undemonstrated claim: nothing else holds it
      e5: false, // a nuclei finding a person marked false, confirmed
      e6: true,  // a standing nuclei finding, confirmed
      e7: false, // the GVM exploit: that count holds it
      e8: true,  // tied to nothing
    })
    const data = await gatherReportData(EXPL_PID)
    // 1 GVM exploit + 1 demonstrated agent finding + e4, e6, e8.
    expect(data.metrics.exploitableCount).toBe(5)
    expect(data.metrics.agentProven).toBe(1)
  })
})
