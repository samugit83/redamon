/**
 * GET /api/triage/findings?facets=0 (INS-2): the board rows without the facets, and without the
 * agent call that counts them (a third scan of every finding). Insights reads the rows only. The
 * guard and the tenant sent to the agent are the same with or without it.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({ eff: vi.fn(), project: vi.fn(), fetch: vi.fn() }))

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overProjectOwner()))
vi.mock('@/lib/access', () => ({ requireEffectiveUser: () => h.eff() }))
vi.mock('@/lib/prisma', () => ({ default: { project: { findUnique: (...a: unknown[]) => h.project(...a) } } }))
vi.mock('@/lib/agentFetch', () => ({
  agentBaseUrl: () => 'http://agent',
  agentFetch: vi.fn(),
  AgentUnreachableError: class extends Error {},
}))
vi.mock('@/lib/agentAuth', () => ({ internalKeyHeaders: (b: Record<string, string> = {}) => b }))
vi.mock('@/lib/triageRun', () => ({
  latestPublishedRunId: async () => 'run-latest',
  latestRunIdFrom: () => null,
}))

import { GET } from './route'

const OWNER = 'alice'
const PROJECT = 'p-board'

const get = (query = '') => GET(new NextRequest(`http://x/api/triage/findings?projectId=${PROJECT}${query}`))
const answer = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
const ops = () => h.fetch.mock.calls.map(c => JSON.parse((c[1] as RequestInit).body as string))

beforeEach(() => {
  vi.clearAllMocks()
  globalThis.fetch = h.fetch as unknown as typeof fetch
  h.eff.mockResolvedValue({ userId: OWNER })
  h.project.mockResolvedValue({ id: PROJECT, userId: OWNER })
  h.fetch.mockImplementation(async (_url: string, init: RequestInit) => {
    const op = JSON.parse(init.body as string).op
    return op === 'triage_facets'
      ? answer({ total: 4, found_by: { agent: 3, scanners: 1 }, agent_untriaged: 2 })
      : answer({ findings: [{ id: 'v1' }], total: 1 })
  })
})

describe('facets=0', () => {
  test('skips the facet count: only the list goes to the agent', async () => {
    const res = await get('&facets=0')
    expect(res.status).toBe(200)
    expect(ops().map(b => b.op)).toEqual(['list_findings'])
    const body = await res.json()
    expect(body).toEqual({ findings: [{ id: 'v1' }], total: 1, latestRunId: 'run-latest' })
    expect(body).not.toHaveProperty('facets')
    expect(body).not.toHaveProperty('agentUntriaged')
  })

  test('the list still goes for the project and its owner', async () => {
    await get('&facets=0')
    expect(ops()[0]).toMatchObject({ op: 'list_findings', user_id: OWNER, project_id: PROJECT })
  })

  test('another project the caller cannot see is still 404, and nothing reaches the agent', async () => {
    h.eff.mockResolvedValue({ userId: 'mallory' })
    expect((await get('&facets=0')).status).toBe(404)
    expect(h.fetch).not.toHaveBeenCalled()
  })
})

describe('without facets=0', () => {
  test.each(['', '&facets=1', '&facets='])('%s: the list and the facets, as before', async (query) => {
    const body = await (await get(query)).json()
    expect(ops().map(b => b.op).sort()).toEqual(['list_findings', 'triage_facets'])
    expect(body.facets).toEqual({ total: 4, found_by: { agent: 3, scanners: 1 } })
    expect(body.agentUntriaged).toBe(2)
  })
})
