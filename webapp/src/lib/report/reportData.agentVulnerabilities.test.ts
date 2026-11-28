/**
 * The report and the RedAmon agent's own findings (`Vulnerability {source:
 * 'agent'}`), through the real gatherReportData over a graph double that
 * answers by query:
 *   - the agent's source arm comes before the endpoint's, so an agent finding
 *     with a FOUND_AT endpoint is "RedAmon agent", never "DAST";
 *   - the legacy risk sum (no triage run yet) does not count a weakness twice:
 *     a chain finding already on the board as an agent vulnerability, or
 *     confirming a scanner finding, adds nothing beside that finding;
 *   - "Confirmed Exploits" counts each demonstrated exploit once;
 *   - the summary and the stored counts come from the counted finding list.
 *
 * Run: npx vitest run src/lib/report/reportData.agentVulnerabilities.test.ts
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { gatherReportData, queryAttackChains, queryVulnerabilities } from './reportData'
import { MUTEABLE_FINDING_LABELS } from '@/lib/mcp/findingLabels'
import { notMuted } from '@/lib/graphMute'
import { reportCountable } from '@/lib/triage/reportable'
import { standingAgentFinding } from '@/lib/insights/queries'
import { chainTargetsCypher, demonstratedAgentFinding } from './agentFindings'
import { inSeverityBreakdown } from '@/lib/triage/disposition'

type Row = Record<string, unknown>
const h = vi.hoisted(() => ({
  findings: [] as Row[],
  exploitSuccesses: [] as Row[],
  gvmExploits: [] as Row[],
  counts: { total: 0, promoted: 0, confirming: 0 } as Row,
  queries: [] as string[],
}))

const record = (fields: Row) => ({ get: (k: string) => fields[k] ?? null })

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (cypher: string) => {
      h.queries.push(cypher)
      if (cypher.includes('v.cvss_score AS cvssScore')) return { records: h.findings.map(record) }
      // Section 3's breakdown only: other sources' severity reads share the RETURN.
      if (cypher.includes(inSeverityBreakdown('v')) && cypher.includes('RETURN v.severity AS severity, count(v) AS count')) {
        const bySev = new Map<string, number>()
        for (const f of h.findings) bySev.set(String(f.severity), (bySev.get(String(f.severity)) ?? 0) + 1)
        return { records: [...bySev].map(([severity, count]) => record({ severity, count })) }
      }
      if (cypher.includes('f.metasploit_module AS module')) return { records: h.exploitSuccesses.map(record) }
      if (cypher.includes('ex.cvss_score AS cvssScore')) return { records: h.gvmExploits.map(record) }
      if (cypher.includes('RETURN count(f) AS total')) return { records: [record(h.counts)] }
      if (cypher.includes('count(DISTINCT v) AS boardFindings')) return { records: [record(h.counts)] }
      return { records: [] }
    },
    close: async () => {},
  }),
}))

vi.mock('@/lib/prisma', () => ({
  default: {
    project: {
      findUniqueOrThrow: async ({ where }: { where: { id: string } }) => ({
        id: where.id, userId: 'owner-1', name: 'synthetic', targetDomain: 'example.test', targetIps: [],
        domainBatchGroups: null, stealthMode: false, roeDocumentName: null, roeParsedJson: null,
      }),
    },
    remediation: { findMany: async () => [] },
    scanJob: { findFirst: async () => null },
    conversation: { findMany: async () => [] },
    fireteam: { findMany: async () => [] },
  },
}))

const agentRow = (over: Row = {}): Row => ({
  name: 'SQL injection in id', severity: 'critical', source: 'agent', category: 'sqli',
  matchedAt: 'https://app.example.test/orders/42', host: 'app.example.test', target: 'https://app.example.test',
  parentType: 'BaseURL', endpointPath: '/orders/42', findingSource: 'RedAmon agent',
  agentProven: true, personConfirmed: false, agentParameter: 'id', agentHttpMethod: 'POST', cveIds: ['CVE-2099-0001'],
  ...over,
})
/** A finding a chain success is tied to, as the query's `boardTargets` returns it: a standing scanner Vulnerability by default. */
const target = (over: Row = {}): Row => ({
  rel: 'EVIDENCES', labels: ['Vulnerability'], demonstrated: false, stale: false,
  triageState: null, triageStatus: null, triageSource: null, ...over,
})
/** A chain exploit success as the report's query returns it: its targets decide its flags (successFlags). */
const success = (title: string, targets: Row[] = [], boardFinding: string | null = null): Row => ({
  title, targetIp: '192.0.2.10', targetPort: 443, module: null, evidence: null, attackType: 'sqli',
  findingType: 'exploit_success', cveIds: [], boardFinding, boardTargets: targets,
})
const promotedSuccess = (title: string) => success(title, [target({ demonstrated: true })], 'SQL injection in id')
const confirmingSuccess = (title: string) => success(title, [target({ rel: 'CONFIRMS' })])

/** The legacy formula's output for a raw sum (reportData.ts: min(100, round(15 ln(raw + 1)))). */
const legacy = (raw: number) => Math.min(100, Math.round(15 * Math.log(raw + 1)))

beforeEach(() => {
  h.findings = []
  h.exploitSuccesses = []
  h.gvmExploits = []
  h.counts = { total: 0, promoted: 0, confirming: 0, dismissed: 0, boardFindings: 0 }
  h.queries = []
})

describe('the finding source', () => {
  test('the agent arm comes before the endpoint arm, so an agent finding is never "DAST"', async () => {
    const session = { run: vi.fn(async (q: string) => { h.queries.push(q); return { records: [] } }) }
    await queryVulnerabilities(session, 'p1')
    const list = h.queries.find(q => q.includes('v.cvss_score AS cvssScore'))!
    const agent = list.indexOf("WHEN v.source = 'agent' THEN 'RedAmon agent'")
    expect(agent).toBeGreaterThan(-1)
    expect(agent).toBeLessThan(list.indexOf("WHEN ep IS NOT NULL THEN 'DAST'"))
    expect(list).toContain('v.agent_parameter AS agentParameter')
    expect(list).toContain('coalesce(v.agent_proven, false) = true AS agentProven')
  })

  test('the agent fields are read on the agent rows only', async () => {
    h.findings = [agentRow(), { ...agentRow({ source: 'nuclei', findingSource: 'DAST', name: 'nuclei row' }) }]
    const data = await gatherReportData('p1')
    const [agent, scanner] = data.vulnerabilities.findings
    expect(agent).toMatchObject({ findingSource: 'RedAmon agent', agentProven: true, agentParameter: 'id', agentHttpMethod: 'POST', cveIds: ['CVE-2099-0001'] })
    expect(scanner.agentProven).toBeUndefined()
    expect(scanner.cveIds).toBeUndefined()
  })

  test('a white-box finding brings its code locations and basis; a black-box one an empty list', async () => {
    const session = { run: vi.fn(async (q: string) => { h.queries.push(q); return { records: [] } }) }
    await queryVulnerabilities(session, 'p1')
    const list = h.queries.find(q => q.includes('v.cvss_score AS cvssScore'))!
    expect(list).toContain('coalesce(v.agent_code_locations, []) AS agentCodeLocations')
    expect(list).toContain('v.agent_evidence_basis AS agentEvidenceBasis')
    h.findings = [agentRow({ agentCodeLocations: ['app/db.py:21 (sink search)', 7], agentEvidenceBasis: 'both' }), agentRow()]
    const data = await gatherReportData('p1')
    const [white, black] = data.vulnerabilities.findings
    expect(white).toMatchObject({ agentCodeLocations: ['app/db.py:21 (sink search)'], agentEvidenceBasis: 'both' })
    expect(black).toMatchObject({ agentCodeLocations: [], agentEvidenceBasis: null })
  })
})

describe('the legacy risk (no triage run)', () => {
  test('a chain exploit success on the board as the agent vulnerability adds nothing beside it', async () => {
    h.findings = [agentRow()]
    h.exploitSuccesses = [promotedSuccess('Dumped the orders table')]
    const onBoard = await gatherReportData('p1')
    // vulnScore counts the critical agent vulnerability once (40); the chain success adds no 100.
    expect(onBoard.metrics.riskScore).toBe(legacy(40))

    h.exploitSuccesses = [success('An exploit nothing recorded')]
    const offBoard = await gatherReportData('p1')
    expect(offBoard.metrics.riskScore).toBe(legacy(40 + 100))
  })

  test('a chain success confirming a scanner finding adds nothing to the risk beside that finding', async () => {
    h.findings = [agentRow({ source: 'nuclei', findingSource: 'Nuclei', agentProven: undefined })]
    h.exploitSuccesses = [confirmingSuccess('Confirmed the nuclei finding')]
    expect((await gatherReportData('p1')).metrics.riskScore).toBe(legacy(40))
  })

  test('the top chain findings leave out the ones on the board, so their severity is not summed twice', async () => {
    const session = { run: vi.fn(async (q: string) => { h.queries.push(q); return { records: [] } }) }
    await queryAttackChains(session, 'p1', 'owner-1')
    const top = h.queries.find(q => q.includes('f.evidence AS evidence, targetHost'))!
    expect(top).toContain('WHERE NOT (f)-[:EVIDENCES|CONFIRMS]->()')
    const exploits = h.queries.find(q => q.includes('f.metasploit_module AS module'))!
    // `onBoard` is "tied to any finding on either edge", read from this list (successFlags).
    expect(exploits).toContain(`${chainTargetsCypher('f')} AS boardTargets`)
    // The board name is a standing agent finding, by the rule Insights uses.
    expect(exploits).toContain(`(f)-[:EVIDENCES]->(v) WHERE ${standingAgentFinding('v')} | v.name`)
    expect(standingAgentFinding('v')).toContain(notMuted('v'))
    expect(standingAgentFinding('v')).toContain(reportCountable('v'))
  })

  test('each success returns the findings it is tied to, on both edges, with what the count reads of them', async () => {
    const session = { run: vi.fn(async (q: string) => { h.queries.push(q); return { records: [] } }) }
    await queryAttackChains(session, 'p1', 'owner-1')
    const exploits = h.queries.find(q => q.includes('f.metasploit_module AS module'))!
    expect(exploits).toContain(`${chainTargetsCypher('f')} AS boardTargets`)
    expect(chainTargetsCypher('f')).toContain('[(f)-[r:EVIDENCES|CONFIRMS]->(t) | {rel: type(r), labels: labels(t)')
    expect(chainTargetsCypher('f')).toContain(`demonstrated: ${demonstratedAgentFinding('t')}`)
    expect(chainTargetsCypher('f')).toContain('stale: t.stale_since IS NOT NULL')
  })

  test('"promoted" is counted by the board rule Insights uses, and the rest split out', async () => {
    const session = { run: vi.fn(async (q: string) => { h.queries.push(q); return { records: [] } }) }
    await queryAttackChains(session, 'p1', 'owner-1')
    const counts = h.queries.find(q => q.includes('RETURN count(f) AS total'))!
    expect(counts).toContain(`EXISTS { (f)-[:EVIDENCES]->(v) WHERE ${standingAgentFinding('v')} } AS promoted`)
    expect(counts).toContain('count(CASE WHEN NOT promoted AND NOT confirms AND evidences THEN 1 END) AS dismissed')
    const board = h.queries.find(q => q.includes('count(DISTINCT v) AS boardFindings'))!
    expect(board).toContain('MATCH (f:ChainFinding {project_id: $pid, user_id: $uid})-[:EVIDENCES]->(v)')
    expect(board).toContain(standingAgentFinding('v'))
  })

  test('the triage-risk read names the shared finding labels', async () => {
    await gatherReportData('p1')
    const risks = h.queries.find(q => q.includes('RETURN n.triage_risk AS risk'))!
    expect(risks).toContain(`MATCH (n:${MUTEABLE_FINDING_LABELS.join('|')})`)
  })
})

describe('Confirmed Exploits', () => {
  test('each demonstrated exploit counts once: GVM, a demonstrated agent finding, a chain success on neither', async () => {
    h.gvmExploits = [{ name: 'GVM exploit', severity: 'critical', cvssScore: 9.8, cisaKev: false, cveIds: [] }]
    h.findings = [agentRow(), agentRow({ name: 'Reflected XSS', agentProven: false, severity: 'medium' })]
    h.exploitSuccesses = [
      promotedSuccess('promoted to the agent vulnerability'),
      confirmingSuccess('confirms a scanner finding'),
      success('on the board as nothing'),
    ]
    const data = await gatherReportData('p1')
    // 1 GVM + 1 demonstrated agent finding + the 2 chain successes neither holds.
    expect(data.metrics.exploitableCount).toBe(4)
  })

  test('a chain success confirming a nuclei finding counts once: nothing else holds it', async () => {
    h.findings = [agentRow({ source: 'nuclei', findingSource: 'Nuclei', agentProven: undefined })]
    h.exploitSuccesses = [confirmingSuccess('Exploited the nuclei finding')]
    expect((await gatherReportData('p1')).metrics.exploitableCount).toBe(1)
  })

  test('a chain success confirming a GVM exploit is that exploit, counted once', async () => {
    h.gvmExploits = [{ name: 'GVM exploit', severity: 'critical', cvssScore: 9.8, cisaKev: false, cveIds: [] }]
    h.exploitSuccesses = [success('Confirmed the GVM exploit', [target({ rel: 'CONFIRMS', labels: ['ExploitGvm'] })])]
    expect((await gatherReportData('p1')).metrics.exploitableCount).toBe(1)
  })

  describe('a person\'s dismissal on the board stands, on either edge', () => {
    const count = async (targets: Row[]) => {
      h.exploitSuccesses = [success('The chain exploit', targets)]
      return (await gatherReportData('p1')).metrics.exploitableCount
    }
    const rejected = { triageStatus: 'likely_noise', triageSource: 'human' }

    test.each([
      ['an undemonstrated agent finding a person marked false', [target(rejected)], 0],
      ['an undemonstrated agent finding a run resolved', [target({ triageState: 'fixed' })], 0],
      ['a standing undemonstrated agent finding', [target()], 1],
      ['a nuclei finding a person marked false, confirmed', [target({ rel: 'CONFIRMS', ...rejected })], 0],
      ['a muted nuclei finding, confirmed', [target({ rel: 'CONFIRMS', labels: ['Vulnerability', 'Muted'] })], 0],
      ['a nuclei finding its scanner no longer reports, confirmed', [target({ rel: 'CONFIRMS', stale: true })], 0],
      ['a standing nuclei finding, confirmed', [target({ rel: 'CONFIRMS' })], 1],
      ['an AI review alone, which never removes a finding', [target({ rel: 'CONFIRMS', triageStatus: 'likely_noise', triageSource: 'ai' })], 1],
    ])('a success tied to %s counts %i', async (_case, targets, expected) => {
      expect(await count(targets)).toBe(expected)
    })
  })

  test('an undemonstrated agent finding is not an exploit', async () => {
    h.findings = [agentRow({ agentProven: false })]
    expect((await gatherReportData('p1')).metrics.exploitableCount).toBe(0)
  })
})

describe('the agent summary and the stored counts', () => {
  test('come from the counted finding list, with each status', async () => {
    h.findings = [
      agentRow(),
      agentRow({ name: 'IDOR on orders', agentProven: false, personConfirmed: true, severity: 'high' }),
      agentRow({ name: 'Reflected XSS', agentProven: false, severity: 'medium' }),
      agentRow({ source: 'nuclei', findingSource: 'Nuclei', name: 'not the agent', severity: 'low' }),
    ]
    h.counts = { total: 6, promoted: 3, confirming: 1, dismissed: 1, boardFindings: 2 }
    const data = await gatherReportData('p1')
    expect(data.agentVulnerabilities).toMatchObject({ total: 3, proven: 1, personConfirmed: 1 })
    expect(data.agentVulnerabilities!.bySeverity).toEqual([
      { severity: 'critical', count: 1 }, { severity: 'high', count: 1 }, { severity: 'medium', count: 1 },
    ])
    expect(data.agentVulnerabilities!.top.map(t => t.status)).toEqual(['Demonstrated', 'Confirmed by a person', 'Candidate'])
    expect(data.agentVulnerabilities!.top[0]).toEqual({
      name: 'SQL injection in id', severity: 'critical', status: 'Demonstrated',
      target: 'https://app.example.test/orders/42', weakness: 'sqli',
    })
    expect(data.metrics.agentVulnerabilities).toBe(3)
    expect(data.metrics.agentProven).toBe(1)
    expect(data.attackChains.promotedChainFindings).toBe(3)
    expect(data.attackChains.confirmingChainFindings).toBe(1)
    expect(data.attackChains.dismissedChainFindings).toBe(1)
    expect(data.attackChains.boardFindings).toBe(2)
  })
})
