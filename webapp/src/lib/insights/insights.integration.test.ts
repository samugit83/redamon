/** @vitest-environment node */
/**
 * L4, real Neo4j: Insights v2's reads over one synthetic project, checked the
 * way the mockup's invariants check its data (plan §9), and against the report.
 *
 *   - one counted set: the disposition cards, the board sections and the flow
 *     agree; the flow's columns equal the cards and the three "not counted"
 *     numbers, and a finding both muted and stale counts once, as muted;
 *   - the Findings charts' series sum to their totals, a fix bar and the open
 *     work per host count no excluded finding;
 *   - severity x evidence covers every CVE once, a CVE never looked up is not
 *     plotted, and its intel is null, never 0;
 *   - agent leads and stale findings are left out of every count;
 *   - tenant isolation: a second owner scanned the same host, and none of its
 *     nodes reaches this project's numbers;
 *   - report parity: the report's own query functions count the same
 *     subdomains, IPs, endpoints (observed and declared), certificates, CVEs,
 *     dispositions and chains;
 *   - chain step content is stripped below raw-data access.
 *
 * Skipped unless a Neo4j answers. To run it:
 *   NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=... \
 *     npx vitest run src/lib/insights/insights.integration.test.ts
 */
import { describe, test, expect, beforeAll, afterAll, vi } from 'vitest'
import neo4j, { type Driver, type Session } from 'neo4j-driver'

vi.mock('@/lib/prisma', () => ({
  default: {
    triageRun: { findUnique: async () => null, findFirst: async () => null, findMany: async () => [], updateMany: async () => ({}) },
    project: { findUnique: async () => ({ ipMode: false, ipHostnameMode: null, ipHostnameInclude: [], ipHostnameExclude: [] }) },
  },
}))

import { readSummary } from './summary'
import { readFindingsCharts } from './findings'
import { buildCvesAnswer, readCveCore, readProofEvidence, readTechHosts } from './cves'
import { readSurface } from './surface'
import { readChains } from './chains'
import { DISPOSITIONS, FLOW_TARGETS, GRADES } from './vocab'
import { fixtureFindings, fixtureIds } from './__testing__/fixture'
import { queryAttackChains, queryAttackSurface, queryCveIntelligence, queryGraphOverview } from '@/lib/report/reportData'
import { disposition, queryDispositionSummary } from '@/lib/triage/disposition'

const URI = process.env.NEO4J_URI || 'bolt://localhost:7687'
const USER = process.env.NEO4J_USER || 'neo4j'
const PASSWORD = process.env.NEO4J_PASSWORD || ''

const ids = fixtureIds()
const keys = { pid: ids.pid, uid: ids.uid }
const OWNER_ACCESS = { level: 'owner' as const, toggles: { rawData: true } }
const READER_ACCESS = { level: 'read' as const, toggles: { rawData: false } }

let driver: Driver | undefined
let session: Session | undefined
let alive = false

async function seed(s: Session) {
  const p = { uid: ids.uid, pid: ids.pid, ouid: ids.otherUid, opid: ids.otherPid }
  // Infrastructure: three hosts, current and passive DNS, two addresses plus an IPv6 one.
  await s.run(`
    CREATE (d:Domain {name: 'example.test', user_id: $uid, project_id: $pid, is_wildcard_zone: false})
    CREATE (sApp:Subdomain {name: 'app.example.test', status: '200', user_id: $uid, project_id: $pid})
    CREATE (sApi:Subdomain {name: 'api.example.test', status: '403', user_id: $uid, project_id: $pid})
    CREATE (sOld:Subdomain {name: 'old.example.test', status: 'unverified', user_id: $uid, project_id: $pid})
    CREATE (sDns:Subdomain {name: 'dns.example.test', status: 'resolved', user_id: $uid, project_id: $pid})
    CREATE (ip1:IP {address: '192.0.2.10', version: 'ipv4', ownership: 'dedicated', user_id: $uid, project_id: $pid})
    CREATE (ip2:IP {address: '192.0.2.11', version: 'ipv4', ownership: 'shared_edge', is_cdn: true, cdn_name: 'cloudflare', user_id: $uid, project_id: $pid})
    CREATE (ip3:IP {address: '2001:db8::1', version: 'ipv6', user_id: $uid, project_id: $pid})
    CREATE (sApp)-[:RESOLVES_TO]->(ip1), (sApi)-[:RESOLVES_TO]->(ip2), (sOld)-[:RESOLVES_TO {source: 'shodan_rdns'}]->(ip3)
    CREATE (p443:Port {number: 443, state: 'open', user_id: $uid, project_id: $pid})
    CREATE (p22:Port {number: 22, state: 'open', passive_only: true, user_id: $uid, project_id: $pid})
    CREATE (p443b:Port {number: 443, state: 'open', user_id: $uid, project_id: $pid})
    CREATE (ip1)-[:HAS_PORT]->(p443), (ip1)-[:HAS_PORT]->(p22), (ip2)-[:HAS_PORT]->(p443b)
    CREATE (svc1:Service {name: 'https', product: 'Apache httpd', version: '2.4.49', user_id: $uid, project_id: $pid})
    CREATE (svc2:Service {name: 'ssh', product: 'OpenSSH', user_id: $uid, project_id: $pid})
    CREATE (p443)-[:RUNS_SERVICE]->(svc1), (p22)-[:RUNS_SERVICE]->(svc2)
    CREATE (bApp:BaseURL {url: 'https://app.example.test', source: 'http_probe', nuclei_status: 'complete', js_recon_status: 'no_input', user_id: $uid, project_id: $pid})
    CREATE (bApi:BaseURL {url: 'https://api.example.test', source: 'http_probe', nuclei_status: 'partial', user_id: $uid, project_id: $pid})
    CREATE (bDev:BaseURL {url: 'https://dev.example.test', source: 'http_probe', user_id: $uid, project_id: $pid})
    CREATE (eLogin:Endpoint {path: '/login', category: 'authentication', baseurl: 'https://app.example.test', user_id: $uid, project_id: $pid})
    CREATE (eAdmin:Endpoint {path: '/admin', category: 'admin', anon_status: 200, baseurl: 'https://app.example.test', user_id: $uid, project_id: $pid})
    CREATE (eUsers:Endpoint {path: '/v1/users', category: 'api', openapi_declared_only: true, baseurl: 'https://api.example.test', user_id: $uid, project_id: $pid})
    CREATE (eOrders:Endpoint {path: '/v1/orders', category: 'api', quarantined: true, baseurl: 'https://api.example.test', user_id: $uid, project_id: $pid})
    CREATE (bApp)-[:HAS_ENDPOINT]->(eLogin), (bApp)-[:HAS_ENDPOINT]->(eAdmin), (bApi)-[:HAS_ENDPOINT]->(eUsers), (bApi)-[:HAS_ENDPOINT]->(eOrders)
    CREATE (eLogin)-[:HAS_PARAMETER]->(:Parameter {name: 'user', category: 'auth_params', user_id: $uid, project_id: $pid})
    CREATE (eAdmin)-[:HAS_PARAMETER]->(:Parameter {name: 'next', category: 'redirect_params', user_id: $uid, project_id: $pid})
    CREATE (eUsers)-[:HAS_PARAMETER]->(:Parameter {name: 'id', category: 'id_params', user_id: $uid, project_id: $pid})
    CREATE (bApp)-[:HAS_CERTIFICATE]->(:Certificate {subject: 'app.example.test', not_after: '2020-01-01T00:00:00Z', self_signed: true, user_id: $uid, project_id: $pid})
    CREATE (ip2)-[:HAS_CERTIFICATE]->(:Certificate {subject: 'edge.example.test', not_after: toString(datetime() + duration('P10D')), user_id: $uid, project_id: $pid})
    CREATE (:Certificate {subject: 'orphan.example.test', not_after: '2099-01-01T00:00:00Z', user_id: $uid, project_id: $pid})
    CREATE (tApache:Technology {name: 'Apache httpd', version: '2.4.49', user_id: $uid, project_id: $pid})
    CREATE (tNginx:Technology {name: 'nginx', version: '1.20.0', user_id: $uid, project_id: $pid})
    CREATE (tGrafana:Technology {name: 'Grafana', version: '8.3.0', user_id: $uid, project_id: $pid})
    CREATE (p443)-[:HAS_TECHNOLOGY]->(tApache), (eLogin)-[:USES_TECHNOLOGY]->(tNginx), (bApi)-[:USES_TECHNOLOGY]->(tGrafana)`, p)
  // Global CVE nodes, unique to this run: one with intel, KEV and a PoC; one never looked up; one looked up with a low EPSS.
  await s.run(`
    MERGE (c1:CVE {id: $c1}) SET c1.cvss = 9.8, c1.severity = 'CRITICAL', c1.intel_at = datetime(), c1.kev = true, c1.epss_score = 0.9, c1.has_poc = true, c1.has_template = true
    MERGE (c2:CVE {id: $c2}) SET c2.cvss = 7.5, c2.severity = 'HIGH', c2.kev = true, c2.epss_score = 0.5
    MERGE (c3:CVE {id: $c3}) SET c3.cvss = 5.3, c3.severity = 'MEDIUM', c3.intel_at = datetime(), c3.kev = false, c3.epss_score = 0.02, c3.has_poc = false
    MERGE (c4:CVE {id: $c4}) SET c4.cvss = 4.0
    MERGE (m:MitreData {id: $c1 + '-CWE-22'}) SET m.cwe_id = 'CWE-22', m.cwe_name = 'Path traversal'
    MERGE (c1)-[:HAS_CWE]->(m)
    WITH c1, c2, c3, c4
    MATCH (tApache:Technology {name: 'Apache httpd', user_id: $uid, project_id: $pid})
    MATCH (tNginx:Technology {name: 'nginx', user_id: $uid, project_id: $pid})
    MATCH (tGrafana:Technology {name: 'Grafana', user_id: $uid, project_id: $pid})
    CREATE (tApache)-[:HAS_KNOWN_CVE]->(c1), (tApache)-[:HAS_KNOWN_CVE]->(c2), (tNginx)-[:HAS_KNOWN_CVE]->(c3), (tGrafana)-[:HAS_KNOWN_CVE]->(c4)`,
  { ...p, c1: ids.cve(1), c2: ids.cve(2), c3: ids.cve(3), c4: ids.cve(4) })
  // The findings, on their parents.
  for (const f of fixtureFindings(ids)) {
    const extra = [f.label, ...('muted' in f && f.muted ? ['Muted'] : [])].join(':')
    await s.run(`
      CREATE (n:${extra}) SET n = $props, n.user_id = $uid, n.project_id = $pid
      ${'stale' in f && f.stale ? 'SET n.stale_since = datetime()' : ''}
      WITH n
      OPTIONAL MATCH (b:BaseURL {url: $parentUrl, user_id: $uid, project_id: $pid})
      FOREACH (_ IN CASE WHEN b IS NULL THEN [] ELSE [1] END | CREATE (b)-[:HAS_VULNERABILITY]->(n))`,
    { ...p, props: f.props, parentUrl: f.parent === 'baseApp' ? 'https://app.example.test' : f.parent === 'baseApi' ? 'https://api.example.test' : '' })
  }
  await s.run(`MATCH (g:ExploitGvm {id: 'g-exploit', user_id: $uid, project_id: $pid}), (c:CVE {id: $c1}) CREATE (g)-[:EXPLOITED_CVE]->(c)`,
    { ...p, c1: ids.cve(1) })
  // The agent: a titled chain and an untitled one, steps with content, a proof-grade finding, a failure.
  await s.run(`
    CREATE (ac:AttackChain {chain_id: $chain, title: 'Validate the synthetic export', status: 'completed', attack_path_type: 'cve_exploit',
                            phases_reached: ['informational', 'exploitation'], final_outcome: 'RAW OUTCOME', updated_at: datetime(), user_id: $uid, project_id: $pid})
    CREATE (:AttackChain {chain_id: $chain + '-untitled', status: 'active', user_id: $uid, project_id: $pid})
    CREATE (:AttackChain {chain_id: $chain + '-same-title', title: 'Validate the synthetic export', status: 'completed', user_id: $uid, project_id: $pid})
    CREATE (s1:ChainStep {step_id: $chain + '-1', chain_id: $chain, iteration: 1, phase: 'informational', tool_name: 'execute_curl', success: true,
                          output_summary: 'RAW STEP OUTPUT', thought: 'RAW THOUGHT', tool_args_summary: 'curl -s RAW', created_at: datetime(), user_id: $uid, project_id: $pid})
    CREATE (s2:ChainStep {step_id: $chain + '-2', chain_id: $chain, iteration: 2, phase: 'exploitation', tool_name: 'metasploit_console', success: false,
                          error_message: 'RAW ERROR', created_at: datetime(), user_id: $uid, project_id: $pid})
    CREATE (ac)-[:HAS_STEP]->(s1), (s1)-[:NEXT_STEP]->(s2)
    CREATE (cf:ChainFinding {finding_id: $chain + '-f1', finding_type: 'vulnerability_confirmed', confidence: 90, title: 'Orders answer anonymously',
                             commands_used: 'RAW COMMAND', created_at: datetime(), user_id: $uid, project_id: $pid})
    CREATE (s1)-[:PRODUCED]->(cf)
    CREATE (fl:ChainFailure {failure_id: $chain + '-x1', chain_id: $chain, failure_type: 'exploit_failed', tool_name: 'metasploit_console',
                             lesson_learned: 'RAW LESSON', error_message: 'RAW ERROR', created_at: datetime(), user_id: $uid, project_id: $pid})
    CREATE (s2)-[:FAILED_WITH]->(fl)
    WITH cf
    MATCH (lead:Vulnerability {id: 'lead-confirmed', user_id: $uid, project_id: $pid}), (c3:CVE {id: $c3})
    CREATE (cf)-[:CONFIRMS]->(lead), (cf)-[:FINDING_RELATES_CVE]->(c3)`,
  { ...p, chain: ids.chainId, c3: ids.cve(3) })
  // A second owner scanned the same host: none of this may reach the first project's numbers.
  await s.run(`
    CREATE (s:Subdomain {name: 'app.example.test', status: '200', user_id: $ouid, project_id: $opid})
    CREATE (ip:IP {address: '192.0.2.10', version: 'ipv4', user_id: $ouid, project_id: $opid})
    CREATE (s)-[:RESOLVES_TO]->(ip)
    CREATE (b:BaseURL {url: 'https://app.example.test', source: 'http_probe', nuclei_status: 'complete', user_id: $ouid, project_id: $opid})
    CREATE (b)-[:HAS_ENDPOINT]->(:Endpoint {path: '/login', category: 'authentication', user_id: $ouid, project_id: $opid})
    CREATE (b)-[:HAS_VULNERABILITY]->(:Vulnerability {id: 'v-proven', name: 'Path traversal', source: 'nuclei', severity: 'critical',
      triage_run_id: 'run-9', triage_state: 'open', triage_tier: 'T1', triage_tier_rule: 'proven', triage_disposition: 'reportable',
      triage_host: 'app.example.test', triage_priority_score: 99.0, user_id: $ouid, project_id: $opid})
    CREATE (t:Technology {name: 'Apache httpd', version: '2.4.49', user_id: $ouid, project_id: $opid})
    CREATE (b)-[:USES_TECHNOLOGY]->(t)
    CREATE (:AttackChain {chain_id: $chain + '-other', title: 'Other tenant chain', status: 'completed', user_id: $ouid, project_id: $opid})
    WITH t MATCH (c1:CVE {id: $c1}) CREATE (t)-[:HAS_KNOWN_CVE]->(c1)`,
  { ...p, chain: ids.chainId, c1: ids.cve(1) })
}

beforeAll(async () => {
  if (!PASSWORD) return
  try {
    driver = neo4j.driver(URI, neo4j.auth.basic(USER, PASSWORD))
    session = driver.session()
    await session.run('RETURN 1')
    await seed(session)
    alive = true
  } catch (e) {
    console.warn('[insights live] no Neo4j:', (e as Error).message)
    alive = false
  }
}, 60_000)

afterAll(async () => {
  if (session) {
    await session.run('MATCH (n) WHERE n.project_id IN $pids DETACH DELETE n', { pids: [ids.pid, ids.otherPid] })
    await session.run('MATCH (c:CVE) WHERE c.id STARTS WITH $prefix DETACH DELETE c', { prefix: ids.cve(0).slice(0, -2) })
    await session.run('MATCH (m:MitreData) WHERE m.id STARTS WITH $prefix DETACH DELETE m', { prefix: ids.cve(0).slice(0, -2) })
  }
  if (session) await session.close()
  if (driver) await driver.close()
  const { getDriver } = await import('@/app/api/graph/neo4j')
  await getDriver().close().catch(() => {})
})

const sum = (o: Record<string, number>) => Object.values(o).reduce((a, b) => a + b, 0)

describe('the summary: one counted set', () => {
  test('cards, sections, flow and the not-counted line add up', async (ctx) => {
    if (!alive) ctx.skip()
    const s = await readSummary(keys, { boardRead: true, access: OWNER_ACCESS })
    // The counted set: every finding minus the muted (2), the stale (1, plus the muted one) and the open lead.
    const all = fixtureFindings(ids)
    const countedRows = all.filter(f => !('muted' in f && f.muted) && !('stale' in f && f.stale) && f.props.id !== 'lead-open')
    expect(s.total).toBe(countedRows.length)
    expect(sum(s.disposition!)).toBe(s.total)
    // The same disposition the TypeScript half decides from each board row: its properties, and the
    // agent's proof, which for the confirmed lead is an edge and so a column the board computes.
    const want = { reportable: 0, candidate: 0, info: 0, excluded: 0 }
    for (const f of countedRows) want[disposition({ ...f.props, agent_proof: f.props.id === 'lead-confirmed' }).disposition] += 1
    expect(s.disposition).toEqual(want)
    // The summary's disposition is queryDispositionSummary's.
    const direct = await queryDispositionSummary(session!, ids.pid, ids.uid)
    expect(s.disposition).toEqual({ reportable: direct!.reportable, candidate: direct!.candidate, info: direct!.info, excluded: direct!.excluded })
    expect(s.sections!.reduce((a, b) => a + b, 0)).toBe(s.total)
    expect(sum(s.tiers!)).toBe(s.sections![0])
    expect(s.judged!.personFalsePositive + s.judged!.resolved).toBe(s.disposition!.excluded)
    expect({ leads: s.leadsPending, stale: s.stale, muted: s.muted }).toEqual({ leads: 1, stale: 1, muted: 2 })
    // The flow: each column equals its card or count; the muted-and-stale finding counts once, as muted.
    const col = (k: string) => s.flow!.reduce((n, r) => n + (r as unknown as Record<string, number>)[k], 0)
    for (const d of DISPOSITIONS) expect(col(d)).toBe(s.disposition![d])
    expect([col('muted'), col('stale'), col('leads')]).toEqual([s.muted, s.stale, s.leadsPending])
    expect(col('total')).toBe(s.total! + s.muted! + s.stale! + s.leadsPending!)
    for (const r of s.flow!) expect(r.total).toBe(FLOW_TARGETS.reduce((n, k) => n + r[k], 0))
    expect(s.flow!.find(r => r.label === 'JsReconFinding')).toMatchObject({ muted: 1, stale: 0, total: 1 })
    expect(s.triaged).toBe(true)
    expect(s.infoSplit).toEqual({ publicKeys: 1 })
    expect(s.cveSignals).toMatchObject({ evidence: 3 })
    expect(s.coverage!.nuclei).toMatchObject({ recorded: true, complete: 1, partial: 1, not_scanned: 1 })
    // Two chains that share a title are two chains (the untitled one is not listed, as in the report).
    expect(s.chains).toBe(2)
  })

  test('without triage:read the board blocks are null, the cards are not', async (ctx) => {
    if (!alive) ctx.skip()
    const s = await readSummary(keys, { boardRead: false, access: READER_ACCESS })
    expect([s.sections, s.tiers, s.decidedBy]).toEqual([null, null, null])
    expect(s.disposition).not.toBeNull()
    expect(s.flow).not.toBeNull()
    expect(s.access).toEqual({ level: 'read', raw: false })
  })
})

describe('the Findings charts', () => {
  test('every series sums to its total; fixes and hosts count no excluded finding', async (ctx) => {
    if (!alive) ctx.skip()
    const s = await readSummary(keys, { boardRead: true, access: OWNER_ACCESS })
    const f = await readFindingsCharts(keys)
    expect(f.ranked).toBe(s.sections![0])
    const rowSum = (r: Record<string, unknown>) => DISPOSITIONS.reduce((n, d) => n + Number(r[d] ?? 0), 0)
    expect(f.tierDisp!.reduce((n, r) => n + rowSum(r as unknown as Record<string, unknown>), 0)).toBe(f.ranked)
    expect(f.hist!.reduce((n, h) => n + h.count, 0)).toBe(f.ranked)
    for (const d of DISPOSITIONS) expect(f.byLabel!.reduce((n, r) => n + r[d], 0)).toBe(s.disposition![d])
    expect(f.blockers).toEqual(s.blockers!.slice(0, 7))
    expect(f.scatter!.length).toBeLessThanOrEqual(400)
    expect(f.scatter!.every(p => ['T1', 'T2', 'T3', 'T4'].includes(p.tier))).toBe(true)
    const apache = f.fixes!.find(g => g.key === 'g-apache')!
    expect(apache).toMatchObject({ total: 3, reportable: 2, candidate: 1, info: 0 })
    expect(['v-proven', 'g-exploit']).toContain(apache.best)
    for (const h of f.hosts!) expect(h.reportable + h.candidate + h.info).toBe(h.total)
    expect(f.hosts!.find(h => h.host === 'app.example.test')!.total).toBeGreaterThan(0)
    const secrets = Object.fromEntries(f.secretRows!.map(r => [r.label, r]))
    expect(secrets.Secret).toMatchObject({ live: 1, format_only: 1 })
    // A rejected credential is resolved (excluded), so it is outside the counted secrets... unless still counted:
    expect(secrets.MultiscannerFinding.rejected).toBe(1)
  })
})

describe('the CVE tab', () => {
  test('grades, intel and the chart series follow the rules', async (ctx) => {
    if (!alive) ctx.skip()
    const core = await readCveCore(session!, keys)
    const techs = await readTechHosts(session!, keys)
    const evidence = await readProofEvidence(session!, keys)
    const a = buildCvesAnswer(core, techs, evidence, { filter: 'all', q: null, cursor: 0 })
    expect(a.kpis.total).toBe(4)
    const row = (n: number) => a.rows.find(r => r.id === ids.cve(n))!
    expect(row(1).grade).toBe('proven')
    expect(row(3).grade).toBe('proven')
    expect(row(2).grade).toBe('association')
    // Never looked up: intel is null, not 0 or false, and the CVE is not plotted.
    expect(row(2)).toMatchObject({ kev: null, epss: null, has_poc: null, intelAt: null })
    expect(a.scatter.some(x => x.id === ids.cve(2) || x.id === ids.cve(4))).toBe(false)
    expect(a.kpis.noIntel).toBe(2)
    expect(a.severityGrade.reduce((n, r) => n + GRADES.reduce((m, g) => m + r[g], 0), 0)).toBe(a.kpis.total)
    for (const g of GRADES) expect(a.severityGrade.reduce((n, r) => n + r[g], 0)).toBe(a.rows.filter(r => r.grade === g).length)
    expect(row(1).hosts).toContain('192.0.2.10')
    // The lead the agent confirmed is proof before any run scored it; the open lead is not.
    expect(a.evidence!.map(e => e.findingId).sort()).toEqual(['g-exploit', 'lead-confirmed', 'v-proven'])
    expect(a.evidence!.find(e => e.findingId === 'lead-confirmed')!.kind).toMatch(/^Agent/)
    expect(a.evidence!.find(e => e.findingId === 'g-exploit')!.kind).toBe('GVM active check')
    expect(a.cwes).toEqual([{ cwe: 'CWE-22', name: 'Path traversal', count: 1 }])
    // The other tenant's technology carries CVE 1 too: it adds no host and no CVE here.
    expect(a.hostsTop!.every(h => !h.host.includes('other'))).toBe(true)
  })
})

describe('the attack surface', () => {
  test('counts and buckets, the other tenant left out', async (ctx) => {
    if (!alive) ctx.skip()
    const s = await readSurface(keys)
    expect(s.counts).toMatchObject({ subdomains: 4, subdomainsResolved: 2, ips: 3, baseUrls: 3, endpoints: 3, endpointsDeclaredOnly: 1, certificates: 2 })
    expect(s.counts.endpointsQuarantined).toBe(1)
    expect(s.subdomainStatus.map(x => x.status).sort()).toEqual(['2xx', '401/403', 'resolved', 'unverified'])
    expect(s.ipOwnership).toMatchObject({ dedicated: 1, shared_edge: 1, unknown: 1 })
    expect(s.certificates).toMatchObject({ total: 2, expired: 1, expiringSoon: 1, selfSigned: 1 })
    expect(s.ports.find(p => p.number === 443)).toMatchObject({ hosts: 2 })
    expect(s.endpointCategories.find(c => c.category === 'admin')).toMatchObject({ anon2xx: 1 })
  })
})

describe('the agent chains', () => {
  test('structure for everyone, content only at raw-data access', async (ctx) => {
    if (!alive) ctx.skip()
    const owner = await readChains(keys, OWNER_ACCESS, ids.chainId)
    const reader = await readChains(keys, READER_ACCESS, ids.chainId)
    expect(owner.kpis).toMatchObject({ chains: 2, steps: 2, ok: 1, failed: 1, findings: 1, confirms: 1, confirmsProof: 1 })
    expect(reader.kpis).toEqual(owner.kpis)
    expect(owner.steps!.map(s => s.output)).toEqual(['RAW STEP OUTPUT', 'RAW ERROR'])
    expect(owner.chainFailures![0].lesson).toBe('RAW LESSON')
    expect(owner.finalOutcome).toBe('RAW OUTCOME')
    expect(JSON.stringify(reader)).not.toMatch(/RAW (STEP OUTPUT|THOUGHT|ERROR|LESSON|OUTCOME|COMMAND)|curl -s RAW/)
    expect(reader.steps!.map(s => [s.iteration, s.tool, s.success])).toEqual([[1, 'execute_curl', true], [2, 'metasploit_console', false]])
    expect(reader.steps![0].produced[0]).toMatchObject({ type: 'vulnerability_confirmed', confirms: 'lead-confirmed' })
  })
})

describe('report parity: the report and Insights count the same things', () => {
  test('subdomains, IPs, endpoints, certificates, CVEs, dispositions and chains', async (ctx) => {
    if (!alive) ctx.skip()
    const overview = await queryGraphOverview(session!, ids.pid, ids.uid)
    const cve = await queryCveIntelligence(session!, ids.pid, ids.uid)
    const chains = await queryAttackChains(session!, ids.pid, ids.uid)
    const disp = await queryDispositionSummary(session!, ids.pid, ids.uid)
    const surface = await readSurface(keys)
    const s = await readSummary(keys, { boardRead: true, access: OWNER_ACCESS })
    const ch = await readChains(keys, OWNER_ACCESS, null)
    const core = await readCveCore(session!, keys)
    expect(surface.counts.subdomains).toBe(overview.subdomainStats.total)
    expect(surface.counts.subdomainsResolved).toBe(overview.subdomainStats.resolved)
    expect(surface.counts.ips).toBe(overview.infrastructureStats.totalIps)
    expect(surface.counts.endpoints).toBe(overview.endpointCoverage.endpoints)
    expect(surface.counts.endpointsDeclaredOnly).toBe(overview.endpointCoverage.declaredEndpoints)
    expect(surface.counts.parameters).toBe(overview.endpointCoverage.parameters)
    expect(surface.counts.certificates).toBe(overview.certificateHealth.total)
    expect(surface.certificates).toEqual(overview.certificateHealth)
    expect(core.cves.length).toBe(new Set(cve.cveChains.map((c: { cveId: string }) => c.cveId)).size)
    expect(s.disposition).toEqual({ reportable: disp!.reportable, candidate: disp!.candidate, info: disp!.info, excluded: disp!.excluded })
    expect(s.judged).toEqual(overview.judged)
    expect(ch.kpis.chains).toBe(chains.chains.length)
    expect(s.chains).toBe(chains.chains.length)
    expect(ch.kpis.findings).toBe(chains.chains.reduce((n: number, c: { findings: number }) => n + c.findings, 0))
    // Technologies are read through every observer the schema names, on both surfaces: the one an
    // Endpoint uses, the one a Port runs and the one a BaseURL serves.
    const attack = await queryAttackSurface(session!, ids.pid, ids.uid)
    expect(attack.technologies.map((t: { name: string }) => t.name).sort()).toEqual(['Apache httpd', 'Grafana', 'nginx'])
    expect(surface.counts.technologies).toBe(attack.technologies.length)
    expect(surface.counts.techWithCves).toBe(attack.technologies.filter((t: { cveCount: number }) => t.cveCount > 0).length)
  })
})
