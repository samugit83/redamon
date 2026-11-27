/**
 * Deleting a conversation deletes its agent log folder (LOGS_MANAGEMENT §7.1, L4): after the agent
 * stop, DELETE /logs/projects/{pid}/agent/{session} with the conversation row's project and session.
 * Best effort: a failure is a `log_cleanup` warning and the conversation is still deleted. The
 * route's guards are unchanged, so nothing is deleted for a caller they refuse.
 *
 * Guards, Prisma, the agent, Neo4j and the orchestrator logs client's call are doubles; the client's
 * error reading (logsFailure) is the real one.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const h = vi.hoisted(() => ({
  agentFetch: vi.fn(),
  neo4jRun: vi.fn(),
  requirePermission: vi.fn(),
  findUnique: vi.fn(),
  deleted: vi.fn(),
  deleteSessionLogs: vi.fn(),
}))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: (...a: unknown[]) => h.requirePermission(...a),
}))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: async () => ({ userId: 'author-1' }),
  requireConversationAccess: async () => ({ conversation: { id: 'c1', userId: 'author-1', projectId: 'p1' } }),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    conversation: {
      findUnique: (...a: unknown[]) => h.findUnique(...a),
      delete: (...a: unknown[]) => h.deleted(...a),
    },
  },
}))
vi.mock('@/lib/agentFetch', () => ({
  agentFetch: (...a: unknown[]) => h.agentFetch(...a),
  AgentUnreachableError: class extends Error {},
}))
vi.mock('../../graph/neo4j', () => ({
  getGraphSession: () => ({ run: (...a: unknown[]) => h.neo4jRun(...a), close: async () => {} }),
}))
vi.mock('@/lib/logs/orchestratorLogs', async (orig) => ({
  ...(await orig<typeof import('@/lib/logs/orchestratorLogs')>()),
  deleteSessionLogs: (...a: unknown[]) => h.deleteSessionLogs(...a),
}))

import { DELETE } from './route'
import { OrchestratorLogsError } from '@/lib/logs/orchestratorLogs'

const del = () => DELETE(new NextRequest('http://x/api/conversations/c1', { method: 'DELETE' }), { params: Promise.resolve({ id: 'c1' }) })
const order = (fn: ReturnType<typeof vi.fn>) => fn.mock.invocationCallOrder[0]

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  h.agentFetch.mockReset().mockResolvedValue(new Response('{"stopped":true}', { status: 200 }))
  h.neo4jRun.mockReset().mockResolvedValue({ records: [] })
  h.findUnique.mockReset().mockResolvedValue({ sessionId: 'session-of-c1', userId: 'author-1', projectId: 'p1' })
  h.deleted.mockReset().mockResolvedValue({})
  h.deleteSessionLogs.mockReset().mockResolvedValue({ removed: true })
  h.requirePermission.mockReset().mockResolvedValue({
    effective: { userId: 'author-1' },
    access: { project: { id: 'p1', userId: 'owner-1' }, level: 'owner', toggles: { rawData: true }, via: 'owner' },
  })
})

describe('the log folder goes with the conversation', () => {
  test('after the agent stop and the graph cleanup, with the row\'s project and session, before the row is deleted', async () => {
    const res = await del()
    expect([res.status, await res.json()]).toEqual([200, { success: true }])
    expect(h.deleteSessionLogs.mock.calls).toEqual([['p1', 'session-of-c1']])
    expect(order(h.agentFetch)).toBeLessThan(order(h.neo4jRun))
    expect(order(h.neo4jRun)).toBeLessThan(order(h.deleteSessionLogs))
    expect(order(h.deleteSessionLogs)).toBeLessThan(order(h.deleted))
    expect(h.deleted).toHaveBeenCalledWith({ where: { id: 'c1' } })
  })

  test('the orchestrator refusing: a log_cleanup warning with its code and status, and the conversation is still deleted', async () => {
    h.deleteSessionLogs.mockRejectedValue(new OrchestratorLogsError(503, 'logs_unavailable'))
    const res = await del()
    expect([res.status, await res.json()]).toEqual([200, {
      success: true, warnings: [{ step: 'log_cleanup', code: 'logs_unavailable', status: 503 }],
    }])
    expect(h.deleted).toHaveBeenCalledOnce()
  })

  test('the orchestrator unreachable: orchestrator_unreachable, never the error text', async () => {
    h.deleteSessionLogs.mockRejectedValue(Object.assign(new TypeError('fetch failed at 10.0.0.1'), {
      cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
    }))
    const res = await del()
    const body = await res.json()
    expect(body).toEqual({ success: true, warnings: [{ step: 'log_cleanup', code: 'orchestrator_unreachable' }] })
    expect(JSON.stringify(body)).not.toContain('10.0.0.1')
    expect(h.deleted).toHaveBeenCalledOnce()
  })

  test('a session id the client refuses to send is reported, not deleted around', async () => {
    h.deleteSessionLogs.mockRejectedValue(new OrchestratorLogsError(null, 'invalid_id'))
    const body = await (await del()).json()
    expect(body.warnings).toEqual([{ step: 'log_cleanup', code: 'invalid_id' }])
    expect(h.deleted).toHaveBeenCalledOnce()
  })

  test('a failed agent stop does not skip the log cleanup: both are reported, in order', async () => {
    h.agentFetch.mockResolvedValue(new Response('{}', { status: 502 }))
    h.deleteSessionLogs.mockRejectedValue(new OrchestratorLogsError(500, 'orchestrator_error'))
    const body = await (await del()).json()
    expect(body.warnings).toEqual([
      { step: 'agent_stop', code: 'agent_error', status: 502 },
      { step: 'log_cleanup', code: 'orchestrator_error', status: 500 },
    ])
    expect(h.deleteSessionLogs).toHaveBeenCalledWith('p1', 'session-of-c1')
  })
})

describe('the guards decide first, as before', () => {
  test('a refused permission deletes no log and no row', async () => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Forbidden', code: 'forbidden' }, { status: 403 }))
    expect((await del()).status).toBe(403)
    expect(h.requirePermission).toHaveBeenCalledWith(expect.anything(), 'agent:chat', { projectId: 'p1' })
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
    expect(h.deleted).not.toHaveBeenCalled()
  })

  test('a conversation gone between the guard and the read: 404 and no log call', async () => {
    h.findUnique.mockResolvedValue(null)
    expect((await del()).status).toBe(404)
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
  })
})
