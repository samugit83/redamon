/**
 * The chain cleanups nobody chose per session keep agent vulnerabilities: the "purge orphan chains"
 * button, the graph read's orphan reconcile and the session delete's keep mode delete chain-labelled
 * nodes only. DETACH DELETE then drops a ChainFinding's EVIDENCES edge and leaves the Vulnerability it
 * points at, with its proof and score on the node.
 *
 * Each delete statement those paths send is read here: it matches one node variable, traverses no
 * relationship, and its label filter names exactly the five chain labels. The live counterpart (a real
 * reconcile against a seeded graph) is sessionDelete.integration.test.ts.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({ run: vi.fn(), conversations: vi.fn() }))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: async () => ({
    effective: { userId: 'owner-1' },
    access: { project: { id: 'p1', userId: 'owner-1' }, level: 'owner', toggles: { rawData: true }, via: 'owner' },
  }),
}))
vi.mock('@/lib/prisma', () => ({ default: { conversation: { findMany: (...a: unknown[]) => h.conversations(...a) } } }))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({ run: (...a: unknown[]) => h.run(...a), close: async () => {} }),
}))

import { POST as purgeOrphanChains } from '@/app/api/projects/[id]/purge-orphan-chains/route'
import { reconcileOrphanChains } from '@/app/api/graph/liveRead'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { CHAIN_DELETE_QUERY } from './sessionDelete'

const CHAIN_LABELS = ['AttackChain', 'ChainDecision', 'ChainFailure', 'ChainFinding', 'ChainStep']

/** What a DETACH DELETE statement can reach: its node variables, its relationship patterns, its labels. */
function deleteShape(cypher: string) {
  const labelGroup = cypher.match(/\((n:\w+(?:\s+OR\s+n:\w+)*)\)/)
  return {
    deletes: cypher.match(/DETACH DELETE (\w+)/)?.[1],
    nodePatterns: [...cypher.matchAll(/MATCH\s*\((\w+)/g)].map(m => m[1]),
    traversesRelationships: /-\[|\]-|<-|->/.test(cypher),
    labels: labelGroup ? [...labelGroup[1].matchAll(/n:(\w+)/g)].map(m => m[1]).sort() : [],
  }
}

const deletesOnlyChainNodes = (cypher: string) => {
  expect(deleteShape(cypher)).toEqual({
    deletes: 'n', nodePatterns: ['n'], traversesRelationships: false, labels: CHAIN_LABELS,
  })
  expect(cypher).not.toContain('Vulnerability')
}

beforeEach(() => {
  h.run.mockReset().mockResolvedValue({ records: [] })
  h.conversations.mockReset().mockResolvedValue([{ sessionId: 'live' }])
})

describe('the orphan purges keep agent vulnerabilities', () => {
  test('the "purge orphan chains" button deletes chain nodes only', async () => {
    h.run.mockResolvedValueOnce({ records: [{ get: () => 'orphan-1' }] })
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200 })))
    try {
      const res = await purgeOrphanChains(
        new NextRequest('http://x/api/projects/p1/purge-orphan-chains', { method: 'POST' }),
        { params: Promise.resolve({ id: 'p1' }) },
      )
      expect(await res.json()).toEqual({ purged: 1, stopped: ['orphan-1'] })
    } finally {
      vi.unstubAllGlobals()
    }
    const deletes = h.run.mock.calls.map(c => String(c[0])).filter(q => q.includes('DELETE'))
    expect(deletes).toHaveLength(1)
    deletesOnlyChainNodes(deletes[0])
  })

  test('the graph read\'s orphan reconcile deletes chain nodes only', async () => {
    await reconcileOrphanChains(getGraphSession(), 'p1')
    const deletes = h.run.mock.calls.map(c => String(c[0])).filter(q => q.includes('DELETE'))
    expect(deletes).toHaveLength(1)
    deletesOnlyChainNodes(deletes[0])
  })

  test('the session delete\'s keep mode deletes chain nodes only', () => {
    deletesOnlyChainNodes(CHAIN_DELETE_QUERY)
  })

  test('the check would catch a delete that reached a vulnerability', () => {
    const reaching = `MATCH (n) WHERE n.chain_id = $c AND (n:ChainFinding OR n:AttackChain OR n:ChainStep OR n:ChainDecision OR n:ChainFailure)
      OPTIONAL MATCH (n)-[:EVIDENCES]->(v:Vulnerability) DETACH DELETE n, v`
    expect(deleteShape(reaching).traversesRelationships).toBe(true)
    expect(deleteShape('MATCH (n) WHERE (n:AttackChain OR n:Vulnerability) DETACH DELETE n').labels).toEqual(['AttackChain', 'Vulnerability'])
  })
})
