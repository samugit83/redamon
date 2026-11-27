/** @vitest-environment node */
/**
 * Insights and the RedAmon agent's own findings (`Vulnerability {source:
 * 'agent'}`), without a graph: the proof card's agent arm, `promoted` and the
 * board name in Chains, the words (`SOURCE_LABEL`, "Leads for the agent"), the
 * Worklist's "Found by" filter, and that a host_gone agent finding a run
 * marked gone is excluded. The Cypher itself runs on a real graph in
 * agentFindings.integration.test.ts.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

type Row = Record<string, unknown>
const h = vi.hoisted(() => ({
  answer: (() => []) as (query: string) => Row[],
  queries: [] as string[],
}))

vi.mock('@/lib/prisma', () => ({ default: {} }))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (query: string) => {
      h.queries.push(query)
      return { records: h.answer(query).map(r => ({ get: (k: string) => r[k] ?? null })) }
    },
    close: async () => undefined,
  }),
}))

import {
  AGENT_PROOF_KIND, FOUND_BY, NOT_COUNTED_LABEL, SOURCE_LABEL, foundByOf, sourceLabel,
} from './vocab'
import { agentFindingsCypher, proofEvidenceCypher, chainListCypher, standingAgentFinding } from './queries'
import { agentProofText, proofKind, readProofEvidence } from './cves'
import { chainStepsCypher, chainTableCypher, confirmsCypher, promotedCypher, readChains } from './chains'
import { notMuted } from '@/lib/graphMute'
import { reportCountable } from '@/lib/triage/reportable'
import { disposition } from '@/lib/triage/disposition'
import { filterRows, toWorkRow } from '@/app/insights/components/findings/rows'
import type { TriageFinding } from '@/lib/triage/layers'

beforeEach(() => {
  h.answer = () => []
  h.queries = []
})

describe('the words', () => {
  test('SOURCE_LABEL names the agent; every other source shows as stored', () => {
    expect(SOURCE_LABEL.agent).toBe('RedAmon agent')
    expect(sourceLabel('agent')).toBe('RedAmon agent')
    expect(sourceLabel('nuclei')).toBe('nuclei')
    expect(sourceLabel(null)).toBe('')
  })

  test('a lead is "Leads for the agent", never read as "found by the agent"', () => {
    expect(NOT_COUNTED_LABEL.leads).toBe('Leads for the agent')
    expect(Object.values(NOT_COUNTED_LABEL)).not.toContain('Agent leads')
  })
})

describe('the proof card', () => {
  test('the proof read returns the agent arm: the stored flag on an agent finding', () => {
    const q = proofEvidenceCypher()
    expect(q).toContain("n.source = 'agent' AND coalesce(n.agent_proven, false) = true AS agentProven")
    expect(q).toContain('n.agent_proof_type AS agentProofType')
  })

  test('an agent finding\'s proof is the agent arm, never a CONFIRMS kind', () => {
    const base = { label: 'Vulnerability', gvm: false, validated: false, malicious: false }
    expect(proofKind({ ...base, cfType: null, agentProven: true })).toBe(AGENT_PROOF_KIND)
    expect(proofKind({ ...base, cfType: 'exploit_success', agentProven: false })).toBe('Agent exploit')
    expect(agentProofText('exploit_success')).toBe('Demonstrated by the RedAmon agent (exploit success)')
    expect(agentProofText(null)).toBe('Demonstrated by the RedAmon agent')
  })

  test('readProofEvidence words the agent arm with its proof type', async () => {
    h.answer = () => [{ findingId: 'agent-1', label: 'Vulnerability', nodeId: '7', title: 'SQL injection', target: 'app.example.test',
      gvm: false, cfType: null, validated: false, malicious: false, agentProven: true, agentProofType: 'access_gained', cves: [] }]
    const session = { run: async (q: string) => ({ records: h.answer(q).map(r => ({ get: (k: string) => r[k] ?? null })) }) }
    const [e] = await readProofEvidence(session, { pid: 'p1', uid: 'u1' })
    expect(e).toMatchObject({ kind: 'RedAmon agent', text: 'Demonstrated by the RedAmon agent (access gained)' })
  })
})

describe('Chains', () => {
  test('one rule for "on the board": the agent\'s own Vulnerability, unmuted, not judged false, not resolved', () => {
    const rule = standingAgentFinding('v')
    expect(rule).toContain('v:Vulnerability')
    expect(rule).toContain("v.source = 'agent'")
    expect(rule).toContain(notMuted('v'))
    expect(rule).toContain(reportCountable('v'))
    expect(() => standingAgentFinding('v) OR (x')).toThrow()
  })

  test('promoted counts the agent vulnerabilities the chain findings EVIDENCE by that rule, tenant-keyed', () => {
    const q = promotedCypher()
    expect(q).toContain('(pf:ChainFinding)-[:EVIDENCES]->(pv)')
    expect(q).toContain(standingAgentFinding('pv'))
    expect(q).toContain('pf.user_id = $uid AND pf.project_id = $pid')
    expect(q).toContain('count(DISTINCT pv) AS promoted')
    // The confirmed set is unchanged: a chain never CONFIRMS the agent's own finding.
    expect(confirmsCypher()).not.toContain('EVIDENCES')
  })

  test('the chain list, the chain table and the steps read the board finding by the same rule', () => {
    for (const q of [chainListCypher(), chainTableCypher(), chainStepsCypher()]) {
      expect(q).toMatch(/-\[:EVIDENCES\]->\(bv\)\s+WHERE /)
      expect(q).toContain(standingAgentFinding('bv'))
    }
    expect(chainListCypher()).toContain('count(DISTINCT bv) AS boardFindings')
    expect(chainTableCypher()).toContain('count(DISTINCT bv) AS boardFindings')
    expect(chainStepsCypher()).toContain('board: bv.name')
  })

  test('readChains returns promoted, each chain\'s board findings and each produced finding\'s board name', async () => {
    h.answer = (q) => {
      if (q === promotedCypher()) return [{ promoted: 2 }]
      if (q === chainTableCypher()) return [{ chainId: 'c1', title: 'Chat one', status: 'completed', phases: [], steps: 1, ok: 1, findings: 2, failures: 0, boardFindings: 1 }]
      if (q.includes('RETURN ac AS node')) return [{ node: { labels: ['AttackChain'], properties: { chain_id: 'c1' } } }]
      if (q === chainStepsCypher()) {
        return [{
          node: { labels: ['ChainStep'], properties: { iteration: 1, success: true } }, targets: [], failures: [],
          produced: [
            { node: { labels: ['ChainFinding'], properties: { finding_type: 'exploit_success', title: 'Dumped orders' } }, confirms: null, board: 'SQL injection in id' },
            { node: { labels: ['ChainFinding'], properties: { finding_type: 'information_disclosure', title: 'Banner' } }, confirms: null, board: null },
          ],
        }]
      }
      return []
    }
    const c = await readChains({ pid: 'p1', uid: 'u1' }, { level: 'owner', toggles: { rawData: true } }, 'c1')
    expect(c.kpis.promoted).toBe(2)
    expect(c.chains[0].boardFindings).toBe(1)
    expect(c.chainFindings!.map(f => f.board)).toEqual(['SQL injection in id', null])
    expect(c.steps![0].produced.map(p => p.board)).toEqual(['SQL injection in id', null])
  })
})

describe('the Reportable card\'s agent line', () => {
  test('counts the agent\'s counted findings and the reportable ones among them', () => {
    const q = agentFindingsCypher()
    expect(q).toContain('MATCH (n:Vulnerability)')
    expect(q).toContain("n.source = 'agent'")
    expect(q).toContain(notMuted('n'))
    expect(q).toContain("disposition = 'reportable'")
  })
})

describe('a host_gone agent finding', () => {
  test('a run marks it gone, so it is excluded, whatever it claimed', () => {
    const props = { source: 'agent', agent_anchor_state: 'host_gone', agent_proven: true, triage_state: 'gone', triage_run_id: 'run-1' }
    expect(disposition(props).disposition).toBe('excluded')
  })
})

describe('the Worklist\'s "Found by" filter', () => {
  const finding = (id: string, source: string) => ({
    id, label: 'Vulnerability', name: id, severity: 'high', source, section: 1,
    triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
  }) as unknown as TriageFinding
  const rows = [finding('a', 'agent'), finding('n', 'nuclei'), finding('g', 'gvm')].map(toWorkRow)
  const none = { disp: null, tier: null, label: null, source: null, decided: null, host: null, blocker: null, q: null }

  test('splits the agent\'s findings from every scanner\'s, like the board', () => {
    expect(FOUND_BY).toEqual(['agent', 'scanners'])
    expect(filterRows(rows, { ...none, found: 'agent' }).map(r => r.f.id)).toEqual(['a'])
    expect(filterRows(rows, { ...none, found: 'scanners' }).map(r => r.f.id)).toEqual(['n', 'g'])
    expect(filterRows(rows, { ...none, found: null })).toHaveLength(3)
    expect(foundByOf(undefined)).toBe('scanners')
  })
})
