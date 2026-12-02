/**
 * The one-statement label count behind the whole-graph badges: every branch is a label scan
 * scoped to the project, each tab counts against its own watermark in its own column, and a tab
 * counts only the labels it covers.
 *
 * Run: npx vitest run src/app/api/analytics/unseen/labelCounts.test.ts
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { notMuted } from '@/lib/graphMute'
import { buildUnseenLabelQuery, readLabelCounts } from './labelCounts'

const T1 = '2026-08-01T00:00:00.000Z'
const T2 = '2026-08-05T00:00:00.000Z'

describe('buildUnseenLabelQuery', () => {
  const tabs = [
    { tab: 'nodeDetails', labels: ['Domain', 'JsReconFinding'], since: T2 },
    { tab: 'jsRecon', labels: ['JsReconFinding'], since: T1 },
  ]

  test('one branch per label, each a label scan scoped to the project', () => {
    const q = buildUnseenLabelQuery(tabs)!
    const branches = q.cypher.split('\nUNION ALL\n')
    expect(branches).toHaveLength(2)
    expect(branches[0]).toContain('MATCH (n:Domain {project_id: $pid})')
    expect(branches[1]).toContain('MATCH (n:JsReconFinding {project_id: $pid})')
    expect(q.cypher).not.toMatch(/MATCH \(n\)/)
    for (const b of branches) expect(b).toContain(notMuted('n'))
  })

  test('each tab has its own watermark and column; a label a tab does not cover counts 0 for it', () => {
    const q = buildUnseenLabelQuery(tabs)!
    expect(q.columns).toEqual({ nodeDetails: 'c0', jsRecon: 'c1' })
    expect(q.params).toEqual({ since0: T2, since1: T1, floor: T1 })
    const [domain, js] = q.cypher.split('\nUNION ALL\n')
    expect(domain).toContain('count(CASE WHEN ts > datetime($since0) THEN 1 END) AS c0')
    expect(domain).toContain('0 AS c1')
    expect(js).toContain('count(CASE WHEN ts > datetime($since0) THEN 1 END) AS c0')
    expect(js).toContain('count(CASE WHEN ts > datetime($since1) THEN 1 END) AS c1')
  })

  test('rows older than the earliest watermark leave before the counts', () => {
    const q = buildUnseenLabelQuery(tabs)!
    expect(q.params.floor).toBe(T1)
    expect(q.cypher).toContain('ts > datetime($floor)')
  })

  test('a label that is not a bare identifier is never interpolated', () => {
    const q = buildUnseenLabelQuery([{ tab: 'all', labels: ['Domain', 'X) DETACH DELETE (n'], since: T1 }])!
    expect(q.cypher).not.toContain('DETACH')
    expect(q.cypher.split('UNION ALL')).toHaveLength(1)
  })

  test('no countable label, no query', () => {
    expect(buildUnseenLabelQuery([])).toBeNull()
    expect(buildUnseenLabelQuery([{ tab: 'all', labels: ['1bad'], since: T1 }])).toBeNull()
  })
})

describe('readLabelCounts', () => {
  test('sums each column over the label branches, unwrapping neo4j integers', async () => {
    const calls: Array<{ cypher: string; params: Record<string, unknown> }> = []
    const rows = [{ c0: { low: 3, high: 0 }, c1: 0 }, { c0: { low: 2, high: 0 }, c1: { low: 4, high: 0 } }]
    const session = {
      run: async (cypher: string, params: Record<string, unknown>) => {
        calls.push({ cypher, params })
        return { records: rows.map(r => ({ get: (k: string) => (r as Record<string, unknown>)[k] })) }
      },
    }
    const counts = await readLabelCounts(session, 'p1', [
      { tab: 'nodeDetails', labels: ['Domain', 'JsReconFinding'], since: T1 },
      { tab: 'jsRecon', labels: ['JsReconFinding'], since: T1 },
    ])
    expect(counts).toEqual({ nodeDetails: 5, jsRecon: 4 })
    expect(calls).toHaveLength(1)
    expect(calls[0].params.pid).toBe('p1')
  })

  test('no tab, no query', async () => {
    const session = { run: async () => { throw new Error('must not run') } }
    expect(await readLabelCounts(session, 'p1', [])).toEqual({})
  })
})
