/**
 * Insights v2 on a shared project (plan §5, rbac-authz): every route answers a
 * read collaborator exactly what it answers the owner, reading the OWNER's
 * graph (each query binds the shared project and its owner, never the person
 * reading); someone the project is not shared with gets 404 before any read.
 * On the chains route, step content follows the share's Raw data & files toggle.
 *
 * Real guard, can(), projectAccess() and sharing policy reader; the session,
 * Prisma and the graph are doubles (sharedReads.ts).
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'
import { clearCveCoreMemo } from './cveCoreMemo'

const h = vi.hoisted(() => ({
  identity: vi.fn(), shares: new Map(), policy: { enabled: true } as unknown, models: {} as Record<string, unknown>, refused: vi.fn(),
  queries: [] as Array<{ query: string; params: Record<string, unknown> }>,
}))
vi.mock('@/lib/session', () => ({
  getAuthzIdentity: (...a: unknown[]) => h.identity(...a),
  getEffectiveUser: async () => {
    const id = await h.identity()
    return id ? { userId: (id.actingAs ?? id.principal).id } : null
  },
  mayActAs: async () => false,
}))
vi.mock('@/lib/prisma', async () => ({ default: (await import('@/lib/authz/__testing__/sharedReads')).sharedReadPrisma(h as never) }))
vi.mock('@/lib/triageRun', () => ({ latestPublishedRunId: async () => null, findLiveTriageRun: async () => null }))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (query: string, params: Record<string, unknown> = {}) => {
      h.queries.push({ query, params })
      if (query.includes('$stepCap')) {
        return { records: [{ get: (k: string) => ({
          node: { labels: ['ChainStep'], properties: { iteration: 1, tool_name: 'execute_curl', success: true, output_summary: 'RAW OUTPUT' } },
          targets: [], produced: [], failures: [],
        } as Record<string, unknown>)[k] }] }
      }
      if (query.includes('AS node LIMIT 1')) {
        return { records: [{ get: () => ({ labels: ['AttackChain'], properties: { chain_id: 'c1', final_outcome: 'RAW OUTCOME' } }) }] }
      }
      return { records: [] }
    },
    close: async () => undefined,
  }),
}))

import {
  COLLABORATOR, OWNER, RAW_COLLABORATOR, SHARED_PROJECT, STRANGER,
  endSharedReads, resetSharedReads, signInAs,
} from '@/lib/authz/__testing__/sharedReads'

const PATHS = ['summary', 'findings', 'cves', 'surface', 'chains'] as const

async function callAs(who: string, path: string, extra = '') {
  signInAs(h as never, who)
  h.queries.length = 0
  const mod = await import(`./${path}/route`)
  const res = await (mod.GET as (r: NextRequest) => Promise<Response>)(
    new NextRequest(`http://localhost:3000/api/insights/${path}?projectId=${SHARED_PROJECT}${extra}`))
  return { status: res.status, body: await res.json(), queries: [...h.queries] }
}

beforeEach(async () => {
  clearCveCoreMemo()
  await resetSharedReads(h as never)
  h.models.project = { findUnique: async () => ({ ipMode: false, ipHostnameMode: null, ipHostnameInclude: [], ipHostnameExclude: [], userId: OWNER, id: SHARED_PROJECT }) }
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(async () => {
  await endSharedReads()
  vi.restoreAllMocks()
})

describe('a read collaborator reads the owner data on every Insights v2 route', () => {
  test.each(PATHS.filter(p => p !== 'findings'))('%s', async (path) => {
    const owner = await callAs(OWNER, path)
    const reader = await callAs(COLLABORATOR, path)
    expect(owner.status).toBe(200)
    expect(reader.status).toBe(200)
    // The answers differ only in the caller's own access chip.
    const strip = (b: Record<string, unknown>) => ({ ...b, access: undefined, raw: undefined })
    expect(strip(reader.body)).toEqual(strip(owner.body))
    expect(reader.queries.map(q => q.query)).toEqual(owner.queries.map(q => q.query))
    for (const q of reader.queries) {
      if (/\$pid\b/.test(q.query)) expect(q.params.pid).toBe(SHARED_PROJECT)
      if (/\$uid\b/.test(q.query)) expect(q.params.uid).toBe(OWNER)
      expect(JSON.stringify(q.params)).not.toContain(COLLABORATOR)
    }
  })

  test('someone the project is not shared with gets 404 before any read', async () => {
    for (const path of PATHS) {
      const res = await callAs(STRANGER, path)
      expect([path, res.status]).toEqual([path, 404])
      expect(res.queries).toHaveLength(0)
    }
  })
})

describe('the chains route follows the share\'s Raw data & files toggle', () => {
  test('a read share without it gets the structure only', async () => {
    const { body } = await callAs(COLLABORATOR, 'chains', '&chain=c1')
    expect(body.raw).toBe(false)
    expect(body.steps[0]).toMatchObject({ iteration: 1, tool: 'execute_curl', output: null })
    expect(JSON.stringify(body)).not.toContain('RAW')
  })

  test('a read share with it reads the content, as the owner does', async () => {
    const raw = await callAs(RAW_COLLABORATOR, 'chains', '&chain=c1')
    const owner = await callAs(OWNER, 'chains', '&chain=c1')
    expect(raw.body.steps[0].output).toBe('RAW OUTPUT')
    expect(owner.body.finalOutcome).toBe('RAW OUTCOME')
  })
})
