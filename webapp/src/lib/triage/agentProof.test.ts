/** @vitest-environment node */
/** The agent's proof of a finding, read live: the rule, its Python twin, and the graph payload's reading of it. */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, test } from 'vitest'
import {
  agentProofCypher, agentProofInGraph, agentProved, proofChainFinding,
  PROOF_DEFAULT_CONFIDENCE, PROOF_MIN_CONFIDENCE, PROOF_TYPES,
} from './agentProof'

const MIXIN = readFileSync(resolve(__dirname, '../../../../graph_db/mixins/recon/triage_mixin.py'), 'utf8')
const flat = (s: string) => s.replace(/\s+/g, ' ')

describe('agentProved', () => {
  test("the agent's own finding: only its stored boolean, only on an agent source", () => {
    expect(agentProved({ source: 'agent', agent_proven: true })).toBe(true)
    for (const v of [false, null, undefined, 'true', 1]) expect(agentProved({ source: 'agent', agent_proven: v })).toBe(false)
    expect(agentProved({ source: 'nuclei', agent_proven: true })).toBe(false)
    expect(agentProved({ agent_proven: true })).toBe(false)
  })

  test("a scanner's finding: only the reader's computed answer", () => {
    expect(agentProved({ source: 'injection_point_scan', agent_proof: true })).toBe(true)
    for (const v of [false, null, undefined, 'true', 1]) expect(agentProved({ source: 'nuclei', agent_proof: v })).toBe(false)
    expect(agentProved({})).toBe(false)
  })
})

describe('agentProofCypher', () => {
  test('both arms, tenant-scoped, on the given variable only, and nothing a caller could have bound', () => {
    const q = agentProofCypher('jf')
    expect(q).toContain("coalesce(jf.source, '') = 'agent' AND coalesce(jf.agent_proven, false) = true")
    expect(q).toContain('(agentProofCf:ChainFinding)-[:CONFIRMS]->(jf)')
    expect(q).toContain('agentProofCf.user_id = jf.user_id AND agentProofCf.project_id = jf.project_id')
    expect(q).toContain(proofChainFinding('agentProofCf'))
    expect(q).not.toMatch(/\bn\.|\bcf\b|\$|Muted/)
  })

  test('a variable that is not a Cypher identifier is refused', () => {
    expect(() => agentProofCypher('n) DETACH DELETE (m')).toThrow(/identifier/)
    expect(() => proofChainFinding('1n')).toThrow(/identifier/)
  })

  test("it is the board row's own rule (triage_mixin _AGENT_PROOF)", () => {
    const types = [...(MIXIN.match(/_PROOF_TYPES = \(([\s\S]*?)\)\n/)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map(m => m[1])
    expect(types).toEqual([...PROOF_TYPES])
    expect(MIXIN).toContain(`_PROOF_MIN_CONFIDENCE = ${PROOF_MIN_CONFIDENCE}\n`)
    expect(MIXIN).toContain(`_PROOF_DEFAULT_CONFIDENCE = ${PROOF_DEFAULT_CONFIDENCE}\n`)
    expect(flat(MIXIN)).toContain('{_AGENT_PROOF} AS agent_proof,')
  })
})

describe('agentProofInGraph', () => {
  const cf = (id: string, properties: Record<string, unknown>, type = 'ChainFinding') => ({ id, type, properties })
  const link = (source: unknown, target: unknown, type = 'CONFIRMS') => ({ source, target, type }) as never
  const proved = (properties: Record<string, unknown>) =>
    agentProofInGraph('7', { nodes: [cf('9', properties)], links: [link('9', '7')] })

  test('every proof type at 70 or more, a missing confidence being the writer\'s default', () => {
    for (const finding_type of PROOF_TYPES) expect(proved({ finding_type, confidence: 70 }), finding_type).toBe(true)
    for (const confidence of [undefined, null, '', 'high']) {
      expect(proved({ finding_type: 'exploit_success', confidence }), String(confidence)).toBe(true)
    }
    expect(proved({ finding_type: 'exploit_success', confidence: '90' })).toBe(true)
  })

  test('a guess, another type, another node and another relation prove nothing', () => {
    expect(proved({ finding_type: 'vulnerability_confirmed', confidence: 69 })).toBe(false)
    expect(proved({ finding_type: 'vulnerability_confirmed', confidence: 0 })).toBe(false)
    expect(proved({ finding_type: 'configuration_found', confidence: 95 })).toBe(false)
    const good = cf('9', { finding_type: 'exploit_success', confidence: 95 })
    expect(agentProofInGraph('8', { nodes: [good], links: [link('9', '7')] })).toBe(false)
    expect(agentProofInGraph('7', { nodes: [good], links: [link('9', '7', 'EVIDENCES')] })).toBe(false)
    expect(agentProofInGraph('7', { nodes: [cf('9', good.properties, 'ChainStep')], links: [link('9', '7')] })).toBe(false)
  })

  test('links whose ends the canvas replaced by nodes, and no graph at all', () => {
    const nodes = [cf('9', { finding_type: 'exploit_success', confidence: 95 })]
    expect(agentProofInGraph('7', { nodes, links: [link({ id: '9' }, { id: '7' })] })).toBe(true)
    expect(agentProofInGraph('7', { nodes: [], links: [link('9', '7')] })).toBe(false)
    expect(agentProofInGraph('7', null)).toBe(false)
    expect(agentProofInGraph('7', {})).toBe(false)
  })
})
