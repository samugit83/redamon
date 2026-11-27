/**
 * The session delete's rules, in the unit gate (the live suite, sessionDelete.integration.test.ts, needs
 * a Neo4j and skips without one):
 *   - what keeps an agent vulnerability: a person's mute but never a mute rule's (`rule:`), a person's
 *     verdict (coalesced, so an untouched node reads false, not null), a live fix item; another session's
 *     evidence, with the tenant key on that pattern too;
 *   - the delete and the preview decide with the same two predicates;
 *   - every node pattern carries the tenant (`user_id`, `project_id`);
 *   - the chain lock comes first and each vulnerability is locked before it is read;
 *   - the transaction: `beforeCommit` runs after the decision and before the commit; if it throws the
 *     graph rolls back; a failed commit is not rolled back on top; nothing is retried.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi } from 'vitest'
import type { Session } from 'neo4j-driver'

vi.mock('@/lib/prisma', () => ({ default: {} }))

import {
  CHAIN_COUNTS_QUERY, CHAIN_DELETE_QUERY, DECIDE_AND_DELETE_QUERY, IS_PROTECTED, IS_SHARED, LOCK_CHAIN_QUERY,
  PREVIEW_QUERY, deleteSessionGraphWithAgentVulnerabilities,
} from './sessionDelete'

const flat = (cypher: string) => cypher.replace(/\s+/g, ' ')

describe('what keeps an agent vulnerability', () => {
  test('a person\'s mute keeps it, a mute rule\'s does not', () => {
    expect(flat(IS_PROTECTED)).toContain("(v:Muted AND NOT coalesce(v.muted_by, '') STARTS WITH 'rule:')")
  })

  test('a person\'s verdict keeps it, read through coalesce so an untouched node is false, never null', () => {
    expect(flat(IS_PROTECTED)).toContain("coalesce(v.triage_source, '') = 'human'")
    expect(IS_PROTECTED).not.toMatch(/[^(]v\.triage_source\s*=/)
  })

  test('a live fix item keeps it, the check coalesced as well', () => {
    expect(flat(IS_PROTECTED)).toContain('coalesce(v.id IN $fixItemFindingIds, false)')
  })

  test('the three arms are ORed: any one of them keeps the node', () => {
    expect(flat(IS_PROTECTED).match(/\bOR\b/g)).toHaveLength(2)
  })

  test('another session\'s evidence keeps it, and that pattern is keyed on the tenant', () => {
    expect(flat(IS_SHARED)).toContain('MATCH (o:ChainFinding {user_id: $userId, project_id: $projectId})-[:EVIDENCES]->(v)')
    expect(flat(IS_SHARED)).toContain('WHERE o.chain_id <> $chainId')
  })

  test('the delete and the preview decide with the same predicates', () => {
    for (const query of [DECIDE_AND_DELETE_QUERY, PREVIEW_QUERY]) {
      expect(query).toContain(`${IS_SHARED} AS isShared`)
      expect(query).toContain(`${IS_PROTECTED} AS isProtected`)
    }
  })

  test('only an unshared, unprotected node is deleted; only agent vulnerabilities are considered', () => {
    expect(flat(DECIDE_AND_DELETE_QUERY)).toContain('collect(CASE WHEN NOT isShared AND NOT isProtected THEN v END) AS doomed')
    expect(flat(DECIDE_AND_DELETE_QUERY)).toContain('FOREACH (x IN doomed | DETACH DELETE x)')
    expect(DECIDE_AND_DELETE_QUERY.match(/DETACH DELETE/g)).toHaveLength(1)
    expect(flat(DECIDE_AND_DELETE_QUERY)).toContain("(v:Vulnerability {source: 'agent', user_id: $userId, project_id: $projectId})")
  })
})

describe('the tenant on every pattern, and the locks', () => {
  test.each([
    ['LOCK_CHAIN_QUERY', LOCK_CHAIN_QUERY],
    ['DECIDE_AND_DELETE_QUERY', DECIDE_AND_DELETE_QUERY],
    ['PREVIEW_QUERY', PREVIEW_QUERY],
    ['CHAIN_COUNTS_QUERY', CHAIN_COUNTS_QUERY],
  ])('%s: every labelled node pattern names user_id and project_id', (_name, query) => {
    const patterns = [...query.matchAll(/\((\w*):(\w+)(\s*\{[^}]*\})?\)/g)]
    expect(patterns.length).toBeGreaterThan(0)
    for (const [whole, , , props] of patterns) {
      expect(props, whole).toMatch(/user_id: \$userId/)
      expect(props, whole).toMatch(/project_id: \$projectId/)
    }
  })

  test('the chain delete keys on the chain id and the tenant', () => {
    expect(flat(CHAIN_DELETE_QUERY)).toContain('n.chain_id = $chainId AND n.user_id = $userId AND n.project_id = $projectId')
  })

  test('the chain is locked on its key; each vulnerability is locked before it is read', () => {
    expect(flat(LOCK_CHAIN_QUERY)).toContain('SET ac._agent_lock = true REMOVE ac._agent_lock')
    const q = flat(DECIDE_AND_DELETE_QUERY)
    expect(q.indexOf('SET v._prune_lock = true REMOVE v._prune_lock')).toBeGreaterThan(-1)
    expect(q.indexOf('SET v._prune_lock')).toBeLessThan(q.indexOf('AS isShared'))
  })
})

describe('the transaction', () => {
  function fakeSession({ failRun = false, failCommit = false } = {}) {
    const calls: string[] = []
    let open = true
    const tx = {
      run: vi.fn(async (query: string) => {
        calls.push(query === LOCK_CHAIN_QUERY ? 'lock' : query === DECIDE_AND_DELETE_QUERY ? 'decide' : query === CHAIN_DELETE_QUERY ? 'chain' : 'other')
        if (failRun) throw Object.assign(new Error('x'), { code: 'Neo.TransientError.Transaction.DeadlockDetected' })
        if (query === DECIDE_AND_DELETE_QUERY) {
          return { records: [{ get: (k: string) => ({ deleted: ['agent-a'], keptShared: ['agent-s'], keptProtected: [] } as Record<string, unknown>)[k] }] }
        }
        return { records: [] }
      }),
      commit: vi.fn(async () => {
        calls.push('commit')
        open = false
        if (failCommit) throw Object.assign(new Error('lost'), { code: 'SessionExpired' })
      }),
      rollback: vi.fn(async () => { calls.push('rollback'); open = false }),
      isOpen: () => open,
    }
    const beginTransaction = vi.fn(() => tx)
    return { session: { beginTransaction } as unknown as Session, beginTransaction, calls }
  }
  const key = { chainId: 'c', userId: 'owner', projectId: 'p' }

  test('lock, decide, chain delete, beforeCommit with the decision, then commit', async () => {
    const { session, calls } = fakeSession()
    const seen: unknown[] = []
    const outcome = await deleteSessionGraphWithAgentVulnerabilities(session, key, [], async (o) => {
      calls.push('beforeCommit')
      seen.push(o)
    })
    expect(calls).toEqual(['lock', 'decide', 'chain', 'beforeCommit', 'commit'])
    expect(outcome).toEqual({ deleted: ['agent-a'], keptShared: ['agent-s'], keptProtected: [] })
    expect(seen).toEqual([outcome])
  })

  test('beforeCommit throwing rolls the graph back and the error reaches the caller', async () => {
    const { session, calls } = fakeSession()
    await expect(deleteSessionGraphWithAgentVulnerabilities(session, key, [], async () => {
      throw Object.assign(new Error('audit insert failed'), { code: 'P2010' })
    })).rejects.toMatchObject({ code: 'P2010' })
    expect(calls).toEqual(['lock', 'decide', 'chain', 'rollback'])
  })

  test('a statement failing rolls back, never reaches beforeCommit, and is not retried', async () => {
    const { session, calls, beginTransaction } = fakeSession({ failRun: true })
    const beforeCommit = vi.fn(async () => {})
    await expect(deleteSessionGraphWithAgentVulnerabilities(session, key, [], beforeCommit)).rejects.toMatchObject({
      code: 'Neo.TransientError.Transaction.DeadlockDetected',
    })
    expect(calls).toEqual(['lock', 'rollback'])
    expect(beforeCommit).not.toHaveBeenCalled()
    expect(beginTransaction).toHaveBeenCalledOnce()
  })

  test('a failed commit is reported, not rolled back on top of', async () => {
    const { session, calls } = fakeSession({ failCommit: true })
    await expect(deleteSessionGraphWithAgentVulnerabilities(session, key, [], async () => {})).rejects.toMatchObject({ code: 'SessionExpired' })
    expect(calls).toEqual(['lock', 'decide', 'chain', 'commit'])
  })
})
