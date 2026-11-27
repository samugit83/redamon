/**
 * The agent-evidence readers: the board detail's `agent` block and the same
 * block built from a graph node. Both are tolerant: an unknown or missing
 * field reads as unknown, never as a claim; a session without a chain id is
 * dropped; another node's EVIDENCES links are never this node's sessions.
 */
import { describe, test, expect } from 'vitest'
import { agentEvidenceFromGraph, anchorText, isAgentFinding, proofTypeText, readAgentEvidence } from './agentEvidence'

describe('readAgentEvidence', () => {
  test('reads the detail block, Neo4j integers included', () => {
    const e = readAgentEvidence({
      proven: true, proof_type: 'credential_found', proven_at: '2026-11-20T10:15:00Z', observations: { low: 5, high: 0 },
      anchor_state: 'exact', anchor_label: 'Port', possible_duplicate_of: ['a', 7, ''],
      sessions: [{ chain_id: 'c1', chat_title: 'Chat', finding_title: 'Creds', seen_at: null, sightings: 2 }, { chat_title: 'no id' }],
      session_count: 1,
    })!
    expect(e).toMatchObject({ proven: true, proofType: 'credential_found', observations: 5, anchorLabel: 'Port', possibleDuplicates: ['a'] })
    expect(e.sessions).toEqual([{ chainId: 'c1', chatTitle: 'Chat', findingTitle: 'Creds', seenAt: null, sightings: 2 }])
    expect(e.sessionCount).toBe(1)
    expect(e.triageState).toBeNull()
  })

  test('the board row\'s state rides along, so "resolved" is said only once a run said it', () => {
    expect(readAgentEvidence({ anchor_state: 'host_gone' }, { triage_state: 'gone' })!.triageState).toBe('gone')
    expect(agentEvidenceFromGraph({ id: 'v', type: 'Vulnerability', properties: { triage_state: 'gone' } }, null).triageState).toBe('gone')
  })

  test('no block, or not an object, is no evidence; a truthy non-boolean is not proof', () => {
    expect(readAgentEvidence(undefined)).toBeNull()
    expect(readAgentEvidence('agent')).toBeNull()
    expect(readAgentEvidence([])).toBeNull()
    expect(readAgentEvidence({ proven: 'yes' })!.proven).toBe(false)
  })

  test('the session count is never below the sessions listed', () => {
    expect(readAgentEvidence({ sessions: [{ chain_id: 'a' }, { chain_id: 'b' }], session_count: 0 })!.sessionCount).toBe(2)
  })
})

describe('agentEvidenceFromGraph', () => {
  test('reads only the EVIDENCES links that end at this node, one session per chain', () => {
    const node = { id: 'v', type: 'Vulnerability', properties: { source: 'agent', agent_observations: 2 } }
    const graph = {
      nodes: [
        node,
        { id: 'cf1', type: 'ChainFinding', properties: { chain_id: 'c1', title: 'one', created_at: '2026-11-01T00:00:00Z' } },
        { id: 'cf2', type: 'ChainFinding', properties: { chain_id: 'c1', title: 'two', created_at: '2026-11-02T00:00:00Z' } },
        { id: 'cf3', type: 'ChainFinding', properties: { chain_id: 'c2', title: 'elsewhere' } },
        { id: 'ac', type: 'AttackChain', properties: { chain_id: 'c1', title: 'Chat one' } },
      ],
      links: [
        { source: 'cf1', target: 'v', type: 'EVIDENCES' },
        { source: { id: 'cf2' }, target: { id: 'v' }, type: 'EVIDENCES' },
        { source: 'cf3', target: 'other', type: 'EVIDENCES' },
      ],
    }
    const e = agentEvidenceFromGraph(node, graph)
    expect(e.sessions).toEqual([{ chainId: 'c1', chatTitle: 'Chat one', findingTitle: 'two', seenAt: '2026-11-02T00:00:00Z', sightings: 2 }])
    expect(e.sessionCount).toBe(1)
    expect(e.observations).toBe(2)
  })

  test('no graph: the node\'s own facts, no sessions', () => {
    const e = agentEvidenceFromGraph({ id: 'v', type: 'Vulnerability', properties: { agent_proven: true } }, null)
    expect(e).toMatchObject({ proven: true, sessions: [], sessionCount: 0 })
  })
})

describe('the words', () => {
  test('each anchor state', () => {
    expect(anchorText('exact', 'BaseURL')).toBe('Attached to BaseURL')
    expect(anchorText('coarse', 'Port')).toContain('recon no longer has the exact place')
    expect(anchorText('host_gone', 'Domain')).toContain('the next triage run counts it as resolved')
    expect(anchorText('host_gone', 'Domain', 'open')).not.toContain('counted it as resolved')
    expect(anchorText('host_gone', 'Domain', 'gone')).toContain('a triage run counted it as resolved')
    expect(anchorText('unanchored', null)).toBe('Not attached to any recon node')
    expect(anchorText(null, null)).toBe('Attachment not recorded')
  })

  test('a proof type in words, and which nodes are the agent\'s', () => {
    expect(proofTypeText('remote_code_execution')).toBe('remote code execution')
    expect(proofTypeText(null)).toBe('')
    expect(isAgentFinding({ source: 'agent' }, 'Vulnerability')).toBe(true)
    expect(isAgentFinding({ source: 'agent' }, 'Secret')).toBe(false)
    expect(isAgentFinding({ source: 'nuclei' })).toBe(false)
  })
})
