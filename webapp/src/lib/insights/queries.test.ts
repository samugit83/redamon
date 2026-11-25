/** @vitest-environment node */
/**
 * The Cypher Insights and the report share (lib/insights/queries.ts), read as
 * text: every anchored node carries both tenant keys (the project and its
 * OWNER), the global CVE / MitreData / Capec nodes are reached only through a
 * tenant node, no display-only property is named, and the counted set is the
 * one rule (notMuted + agentCandidateConfirmedOrNA) everywhere.
 */
import { describe, test, expect, vi } from 'vitest'
import * as queries from './queries'
import * as surface from './surface'
import * as chains from './chains'
import { cypherBuilders, displayOnlyNames, unscopedPatterns, wholeNodeReads } from './__testing__/cypherScope'
import { agentCandidateConfirmedOrNA, notMuted } from '@/lib/graphMute'

vi.mock('@/lib/prisma', () => ({ default: {} }))

const builders = [queries, surface, chains].flatMap(m => cypherBuilders(m as unknown as Record<string, unknown>))

describe('the shared builders', () => {
  test('there are builders to check', () => {
    expect(builders.length).toBeGreaterThan(5)
  })

  test.each(builders)('%s keys every anchored MATCH on the tenant', (_name, cypher) => {
    expect(unscopedPatterns(cypher)).toEqual([])
  })

  test.each(builders)('%s names no display-only property and reads no whole property map', (_name, cypher) => {
    expect(displayOnlyNames(cypher)).toEqual([])
    expect(wholeNodeReads(cypher)).toBe(false)
  })

  test('only the chain step, failure and chain reads return whole nodes, and chains.ts strips them', () => {
    const whole = builders.filter(([, c]) => /\b\w+ AS node\b|\{node: \w+/.test(c)).map(([n]) => n).sort()
    expect(whole).toEqual(['chainNodeCypher', 'chainStepsCypher', 'failuresCypher'])
  })

  test('the counted set is the mute, stale and agent-lead rule, keyed on both tenant keys', () => {
    const c = queries.counted('n')
    expect(c).toContain('n.user_id = $uid AND n.project_id = $pid')
    expect(c).toContain(notMuted('n'))
    expect(c).toContain(agentCandidateConfirmedOrNA('n'))
  })

  test('an agent lead is the complement of the counted rule, a null counting as a lead', () => {
    expect(queries.agentLead('n')).toBe(`NOT coalesce(${agentCandidateConfirmedOrNA('n')}, false)`)
  })

  test('a non-identifier is refused before it reaches Cypher', () => {
    expect(() => queries.tenant('n) DETACH DELETE (m')).toThrow()
  })
})

describe('the scope checker itself', () => {
  test('flags an anchor without the owner key, and a bare reference read', () => {
    expect(unscopedPatterns('MATCH (s:Subdomain) WHERE s.project_id = $pid RETURN s')).toHaveLength(1)
    expect(unscopedPatterns('MATCH (c:CVE) RETURN c')).toHaveLength(1)
    expect(unscopedPatterns('MATCH (n {project_id: $pid}) RETURN n')).toHaveLength(1)
  })

  test('accepts a keyed anchor, a traversal from it, and an inline key bound to it', () => {
    expect(unscopedPatterns(`MATCH (t:Technology)-[:HAS_KNOWN_CVE]->(c:CVE) WHERE t.user_id = $uid AND t.project_id = $pid
      OPTIONAL MATCH (c)-[:HAS_CWE]->(m:MitreData) RETURN c`)).toEqual([])
    expect(unscopedPatterns(`MATCH (ac:AttackChain) WHERE ac.user_id = $uid AND ac.project_id = $pid
      OPTIONAL MATCH (st:ChainStep {chain_id: ac.chain_id, user_id: ac.user_id, project_id: $pid}) RETURN st`)).toEqual([])
  })
})

describe('the integer reader', () => {
  test('reads the driver shape and plain numbers; an unknown stays null', () => {
    expect(queries.toNum({ low: 7, high: 0 })).toBe(7)
    expect(queries.toNum(3)).toBe(3)
    expect(queries.toNum(null)).toBe(0)
    expect(queries.toNumOrNull(null)).toBeNull()
    expect(queries.toNumOrNull({ low: 0, high: 0 })).toBe(0)
  })
})
