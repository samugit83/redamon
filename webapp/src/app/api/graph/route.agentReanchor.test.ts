/**
 * DELETE /api/graph and the RedAmon agent's findings (Vulnerability {source: 'agent'}).
 *
 * Deleting the BaseURL, Port or IP an agent finding hangs off takes its only
 * parent edge with it. The route re-attaches the project's agent findings at
 * once, through the agent's re-anchor, for the project's owner (the graph
 * tenant), not the person deleting. The delete already committed, so a failed
 * re-anchor is a warning, never a failed delete. Deleting an agent finding
 * itself stays a plain delete, with no warning first.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({
  run: vi.fn(), close: vi.fn(), reanchor: vi.fn(), invalidate: vi.fn(),
  eff: vi.fn(), access: vi.fn(),
}))

vi.mock('./neo4j', () => ({ getGraphSession: () => ({ run: h.run, close: h.close }) }))
vi.mock('./cache', () => ({ getCached: () => null, loadGraph: async (_p: string, read: () => Promise<{ data: unknown; info?: unknown }>) => ({ ...(await read()), etag: 'e', timestamp: 0, elements: 0 }), invalidateCache: h.invalidate }))
vi.mock('@/lib/prisma', () => ({ default: {} }))
vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: () => h.eff(),
  requireProjectAccess: (...a: unknown[]) => h.access(...a),
}))
vi.mock('@/lib/agentVulnReanchor', async (orig) => ({
  ...(await orig<typeof import('@/lib/agentVulnReanchor')>()),
  reanchorAgentVulnerabilities: (...a: unknown[]) => h.reanchor(...a),
}))

import { DELETE } from './route'

const OWNER = 'owner-alice'
const MANAGER = 'manager-bob'
const PROJECT = 'proj-1'

/** A driver record whose counts are driver Integers, as Neo4j answers them. */
function answer(deleted: number, labels: string[] | null, agentChildren: number) {
  const int = (n: number) => ({ low: n, high: 0, toNumber: () => n })
  const values: Record<string, unknown> = { deleted: int(deleted), labels, agentChildren: int(agentChildren) }
  return { records: [{ get: (key: string) => values[key] }] }
}

const del = (nodeId = '42') =>
  DELETE(new NextRequest(`http://x/api/graph?nodeId=${nodeId}&projectId=${PROJECT}`, { method: 'DELETE' }))

beforeEach(() => {
  vi.clearAllMocks()
  h.eff.mockResolvedValue({ userId: MANAGER })
  h.access.mockResolvedValue({ project: { id: PROJECT, userId: OWNER } })
  h.reanchor.mockResolvedValue({ ok: true, selected: 2, unanchored: 0 })
})

describe('DELETE /api/graph re-attaches the agent findings a deleted parent held', () => {
  test.each(['BaseURL', 'Port', 'IP'])('deleting a %s parent calls the re-anchor for the owner', async (label) => {
    h.run.mockResolvedValue(answer(1, [label], 2))
    const res = await del()
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ success: true, deleted: 1 })
    expect(h.reanchor).toHaveBeenCalledOnce()
    // The graph tenant is the project's owner, never the person deleting; a
    // person waits on the delete, so the deadline is the short one.
    expect(h.reanchor).toHaveBeenCalledWith(PROJECT, OWNER, 15_000)
    expect(h.invalidate).toHaveBeenCalledWith(PROJECT)
  })

  test('the labels and the agent children are read in the delete statement itself, inside the tenant', async () => {
    h.run.mockResolvedValue(answer(1, ['BaseURL'], 1))
    await del()
    const [query, params] = h.run.mock.calls[0] as [string, Record<string, unknown>]
    const flat = query.replace(/\s+/g, ' ')
    expect(flat).toMatch(/WITH n, labels\(n\) AS nodeLabels, .*DETACH DELETE n/)
    expect(flat).toContain('[(n)-[:HAS_VULNERABILITY]->(v:Vulnerability) WHERE v.project_id = $projectId ' +
      "AND v.user_id = $tenant AND v.source = 'agent' | v]")
    expect(flat).toContain('n.project_id = $projectId AND n.user_id = $tenant')
    expect(flat).toContain('NOT (n:Domain OR n:Subdomain)')
    // The tenant is the owner's id, never the manager's.
    expect(params).toEqual({ nodeId: '42', projectId: PROJECT, tenant: OWNER })
  })

  test('a failed or timed-out re-anchor is a warning on a delete that succeeded', async () => {
    h.run.mockResolvedValue(answer(1, ['BaseURL'], 3))
    h.reanchor.mockResolvedValue({ ok: false, code: 'timeout' })
    const res = await del()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body).toMatchObject({ success: true, deleted: 1 })
    expect(body.warnings).toHaveLength(1)
    expect(body.warnings[0]).toMatch(/reanchor_failed/)
    expect(body.warnings[0]).toMatch(/They are kept/)
    expect(h.invalidate).toHaveBeenCalledWith(PROJECT)
  })

  test('a parent with no agent finding under it calls nothing', async () => {
    h.run.mockResolvedValue(answer(1, ['BaseURL'], 0))
    expect(await (await del()).json()).toEqual({ success: true, deleted: 1 })
    expect(h.reanchor).not.toHaveBeenCalled()
  })

  test.each([['Vulnerability'], ['Endpoint'], ['Technology']])(
    'deleting a %s calls nothing, even an agent finding itself (no warning first)', async (label) => {
      h.run.mockResolvedValue(answer(1, [label], 0))
      const res = await del()
      expect(await res.json()).toEqual({ success: true, deleted: 1 })
      expect(h.reanchor).not.toHaveBeenCalled()
    })

  test('a node not found is still a 404, and nothing is re-anchored', async () => {
    h.run.mockResolvedValue(answer(0, null, 0))
    expect((await del()).status).toBe(404)
    expect(h.reanchor).not.toHaveBeenCalled()
    expect(h.invalidate).not.toHaveBeenCalled()
  })

  test('a failed delete is the graph error, and nothing is re-anchored', async () => {
    h.run.mockRejectedValue(Object.assign(new Error('boom'), { code: 'Neo.ClientError.Statement.SyntaxError' }))
    const res = await del()
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(h.reanchor).not.toHaveBeenCalled()
    expect(h.close).toHaveBeenCalled()
  })
})
