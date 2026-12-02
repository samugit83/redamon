/**
 * readSummary reads the CVE core through the reader it is given (the route's memo, shared with
 * /api/insights/cves), and through readCveCore when it is given none.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { cveCitationsCypher, cveRowsCypher, provenCvesCypher } from './queries'
import type { CveCore } from './cves'

const h = vi.hoisted(() => ({ queries: [] as string[] }))

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (query: string) => {
      h.queries.push(query)
      return { records: [] }
    },
    close: async () => undefined,
  }),
}))
vi.mock('@/lib/prisma', () => ({ default: { triageRun: { findUnique: async () => null } } }))
vi.mock('@/lib/triageRun', () => ({ latestPublishedRunId: async () => null, findLiveTriageRun: async () => null }))

import { readSummary } from './summary'

const KEYS = { pid: 'p1', uid: 'owner-1' }
const ACCESS = { level: 'owner', toggles: { rawData: true } } as never
const CORE_QUERIES = [provenCvesCypher(), cveCitationsCypher(), cveRowsCypher()]

const cve = (id: string, kev: boolean) => ({
  id, cvss: 9.8, severity: 'critical', kev, epss: 0.6, hasPoc: true, hasTemplate: false,
  intelAt: '2026-11-01T00:00:00Z', cwe: null, cweName: null, techIds: [],
})

beforeEach(() => {
  h.queries.length = 0
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('the CVE signals block', () => {
  test('uses the injected reader, with the block session and the tenant keys, and runs no core query', async () => {
    const core: CveCore = {
      proven: new Set(['CVE-2026-0001']),
      citations: new Map(),
      cves: [cve('CVE-2026-0001', true), cve('CVE-2026-0002', false)],
      truncated: false,
    }
    const reader = vi.fn(async () => core)
    const summary = await readSummary(KEYS, { boardRead: true, access: ACCESS, cveCore: reader })
    expect(reader).toHaveBeenCalledTimes(1)
    const [session, keys] = reader.mock.calls[0] as unknown as [{ run: unknown }, unknown]
    expect(typeof session.run).toBe('function')
    expect(keys).toEqual(KEYS)
    expect(h.queries.filter(q => CORE_QUERIES.includes(q))).toEqual([])
    expect(summary.cveSignals).toMatchObject({ kev: 1, epss50: 2, corroborated: 1, associationOnly: 1 })
  })

  test('a reader that fails makes the block null, never zeros', async () => {
    const summary = await readSummary(KEYS, {
      boardRead: true, access: ACCESS, cveCore: async () => { throw new Error('down') },
    })
    expect(summary.cveSignals).toBeNull()
  })

  test('without one, it reads the core itself', async () => {
    await readSummary(KEYS, { boardRead: true, access: ACCESS })
    expect(h.queries.filter(q => CORE_QUERIES.includes(q))).toEqual(CORE_QUERIES)
  })
})
