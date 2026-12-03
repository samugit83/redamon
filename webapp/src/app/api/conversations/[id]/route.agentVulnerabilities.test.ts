/**
 * The session delete's keep-or-delete choice:
 *   - `keep` is the default, with no body or an explicit one: today's best-effort chain delete, no
 *     vulnerability touched, no fix-item read, no audit row, today's answer;
 *   - `delete` needs graph:edit on top of agent:chat (requireAlso, the real one): without it 403
 *     `findings_delete_forbidden` before the run is stopped or anything is deleted;
 *   - `delete` locks the chain, decides and deletes the vulnerabilities and deletes the chain in ONE
 *     explicit graph transaction, keyed on the project's owner, with the live fix items' finding ids;
 *   - its audit row `agent_vulnerabilities.deleted` commits BEFORE the graph does, only when something is
 *     deleted: an insert that fails rolls the graph back with nothing deleted, and a row delete that
 *     fails after the graph commit keeps the audit row;
 *   - two deletes of the same session at once: the first is audited once, the second has nothing to do
 *     and answers success;
 *   - a failed graph transaction (or fix-item read) stops before the logs and the row and answers an
 *     error the person can retry.
 *
 * Guards, Prisma, the agent, Neo4j and the logs client are doubles; requireAlso, the audit writer,
 * auditedTransaction and the transaction handling of lib/agentVulnerabilities are the real ones.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

type Row = Record<string, unknown>
const record = (row: Row) => ({ get: (k: string) => row[k] })

const h = vi.hoisted(() => ({
  agentFetch: vi.fn(),
  neo4jRun: vi.fn(),
  txRun: vi.fn(),
  beginTransaction: vi.fn(),
  commit: vi.fn(),
  rollback: vi.fn(),
  requirePermission: vi.fn(),
  findUnique: vi.fn(),
  deleted: vi.fn(),
  deleteMany: vi.fn(),
  auditCreate: vi.fn(),
  transaction: vi.fn(),
  remediations: vi.fn(),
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
      deleteMany: (...a: unknown[]) => h.deleteMany(...a),
    },
    remediation: { findMany: (...a: unknown[]) => h.remediations(...a) },
    auditLog: { create: () => { throw new Error('an audit row outside the transaction') } },
    $transaction: (fn: (tx: unknown) => Promise<unknown>) => h.transaction(fn),
  },
}))
vi.mock('@/lib/agentFetch', () => ({
  agentFetch: (...a: unknown[]) => h.agentFetch(...a),
  AgentUnreachableError: class extends Error {},
}))
vi.mock('../../graph/neo4j', () => ({
  getGraphSession: () => ({
    run: (...a: unknown[]) => h.neo4jRun(...a),
    beginTransaction: (...a: unknown[]) => h.beginTransaction(...a),
    close: async () => {},
  }),
}))
vi.mock('@/lib/logs/orchestratorLogs', async (orig) => ({
  ...(await orig<typeof import('@/lib/logs/orchestratorLogs')>()),
  deleteSessionLogs: (...a: unknown[]) => h.deleteSessionLogs(...a),
}))

import { DELETE } from './route'
import { clearCache, getCached, setCached } from '../../graph/cache'
import {
  CHAIN_DELETE_QUERY, DECIDE_AND_DELETE_QUERY, DELETE_TX_TIMEOUT_MS, LOCK_CHAIN_QUERY,
} from '@/lib/agentVulnerabilities/sessionDelete'

const OWNER = { project: { id: 'p1', userId: 'owner-1' }, level: 'owner', toggles: { rawData: true }, via: 'owner' }
const CHAT_ONLY = { project: { id: 'p1', userId: 'owner-1' }, level: 'write', toggles: { rawData: false, useAgent: true, manage: false }, via: 'share' }
const MANAGER = { project: { id: 'p1', userId: 'owner-1' }, level: 'write', toggles: { rawData: true, useAgent: true, manage: true }, via: 'share' }

function authFor(access: object, { held = ['agent:chat', 'graph:edit'], signedIn = 'author-1', effective = 'author-1' } = {}) {
  const caps = new Set(held)
  return {
    session: { userId: signedIn, role: 'standard' },
    effective: { userId: effective },
    permission: 'agent:chat',
    capabilities: { has: (p: string) => caps.has(p) },
    access,
  }
}

function del(body?: unknown, contentType = 'application/json') {
  const init: { method: string; body?: string; headers?: Record<string, string> } = { method: 'DELETE' }
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body)
    init.headers = { 'Content-Type': contentType }
  }
  return DELETE(new NextRequest('http://x/api/conversations/c1', init), { params: Promise.resolve({ id: 'c1' }) })
}

const order = (fn: ReturnType<typeof vi.fn>, call = 0) => fn.mock.invocationCallOrder[call]
const nothingDeleted = () => {
  expect(h.beginTransaction).not.toHaveBeenCalled()
  expect(h.neo4jRun).not.toHaveBeenCalled()
  expect(h.deleteSessionLogs).not.toHaveBeenCalled()
  expect(h.deleted).not.toHaveBeenCalled()
  expect(h.deleteMany).not.toHaveBeenCalled()
  expect(h.auditCreate).not.toHaveBeenCalled()
}

/** What the next graph transactions' decide statement answers, one per transaction. */
let decisions: Row[]
let open: boolean
beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'info').mockImplementation(() => {})
  decisions = [{ deleted: ['agent-a', 'agent-b'], keptShared: ['agent-s'], keptProtected: ['agent-h', 'agent-m'] }]
  open = true
  h.agentFetch.mockReset().mockResolvedValue(new Response('{"stopped":true}', { status: 200 }))
  h.neo4jRun.mockReset().mockResolvedValue({ records: [] })
  h.txRun.mockReset().mockImplementation(async (query: string) => {
    if (query === DECIDE_AND_DELETE_QUERY) return { records: [record(decisions.shift() ?? { deleted: [], keptShared: [], keptProtected: [] })] }
    return { records: [] }
  })
  h.commit.mockReset().mockImplementation(async () => { open = false })
  h.rollback.mockReset().mockImplementation(async () => { open = false })
  h.beginTransaction.mockReset().mockImplementation(() => ({
    run: h.txRun, commit: h.commit, rollback: h.rollback, isOpen: () => open,
  }))
  h.findUnique.mockReset().mockResolvedValue({ sessionId: 'session-of-c1', userId: 'author-1', projectId: 'p1' })
  h.deleted.mockReset().mockResolvedValue({})
  h.deleteMany.mockReset().mockResolvedValue({ count: 1 })
  h.auditCreate.mockReset().mockImplementation(async ({ data }: { data: object }) => data)
  h.transaction.mockReset().mockImplementation(async (fn: (tx: unknown) => Promise<unknown>) => fn({ auditLog: { create: h.auditCreate } }))
  h.remediations.mockReset().mockResolvedValue([{ findingIds: ['agent-h', 'nuclei-9'] }, { findingIds: ['agent-h'] }])
  h.deleteSessionLogs.mockReset().mockResolvedValue({ removed: true })
  h.requirePermission.mockReset().mockResolvedValue(authFor(OWNER))
})

describe('keep is the default: the vulnerabilities are not touched', () => {
  test.each([
    ['no body', undefined],
    ['an explicit keep', { agentVulnerabilities: 'keep' }],
    ['a body without the field', {}],
  ])('%s: the best-effort chain delete alone, today\'s answer, no audit row', async (_name, body) => {
    const res = await del(body)
    expect([res.status, await res.json()]).toEqual([200, { success: true }])
    expect(h.neo4jRun.mock.calls).toEqual([[CHAIN_DELETE_QUERY, { chainId: 'session-of-c1', userId: 'owner-1', projectId: 'p1' }]])
    expect(h.beginTransaction).not.toHaveBeenCalled()
    expect(h.remediations).not.toHaveBeenCalled()
    expect(h.transaction).not.toHaveBeenCalled()
    expect(h.deleted).toHaveBeenCalledWith({ where: { id: 'c1' } })
  })

  test('keep needs no graph:edit: a collaborator who may only chat deletes their session as before', async () => {
    h.requirePermission.mockResolvedValue(authFor(CHAT_ONLY))
    const res = await del({ agentVulnerabilities: 'keep' })
    expect(res.status).toBe(200)
    expect(h.deleted).toHaveBeenCalledOnce()
  })

  test('a failed chain delete in keep mode stays a warning, and the conversation goes (unchanged)', async () => {
    h.neo4jRun.mockRejectedValue(Object.assign(new Error('db down at 10.0.0.9'), { code: 'ServiceUnavailable' }))
    const body = await (await del()).json()
    expect(body).toEqual({ success: true, warnings: [{ step: 'graph_cleanup', code: 'ServiceUnavailable' }] })
    expect(h.deleted).toHaveBeenCalledOnce()
  })
})

describe('the body is checked before anything is stopped or deleted', () => {
  test('an unknown mode: 400 invalid_field', async () => {
    const res = await del({ agentVulnerabilities: 'purge' })
    expect([res.status, await res.json()]).toEqual([400, {
      error: 'agentVulnerabilities must be keep or delete', code: 'invalid_field', field: 'agentVulnerabilities',
    }])
    expect(h.agentFetch).not.toHaveBeenCalled()
    nothingDeleted()
  })

  test('a body that is not JSON cannot choose to delete findings: 415', async () => {
    const res = await del('agentVulnerabilities=delete', 'application/x-www-form-urlencoded')
    expect(res.status).toBe(415)
    expect(h.agentFetch).not.toHaveBeenCalled()
    nothingDeleted()
  })

  test('JSON that does not parse: 400', async () => {
    expect((await del('{"agentVulnerabilities":')).status).toBe(400)
    nothingDeleted()
  })
})

describe('delete needs graph:edit', () => {
  test.each([
    ['a collaborator with Use AI agent only (W+A, not M)', authFor(CHAT_ONLY)],
    ['an owner whose set lacks graph:edit', authFor(OWNER, { held: ['agent:chat'] })],
  ])('%s: 403 findings_delete_forbidden, before the run is stopped and with nothing deleted', async (_name, auth) => {
    h.requirePermission.mockResolvedValue(auth)
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, await res.json()]).toEqual([403, {
      error: 'Only a project manager can delete findings', code: 'findings_delete_forbidden', permission: 'graph:edit',
    }])
    expect(h.agentFetch).not.toHaveBeenCalled()
    expect(h.findUnique).not.toHaveBeenCalled()
    expect(h.remediations).not.toHaveBeenCalled()
    nothingDeleted()
  })

  test('the conversation guard and agent:chat still decide first', async () => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Forbidden', code: 'forbidden' }, { status: 403 }))
    const res = await del({ agentVulnerabilities: 'delete' })
    expect(await res.json()).toEqual({ error: 'Forbidden', code: 'forbidden' })
    expect(h.requirePermission).toHaveBeenCalledWith(expect.anything(), 'agent:chat', { projectId: 'p1' })
    nothingDeleted()
  })
})

describe('delete: one graph transaction, its audit row before its commit, then the logs, then the row', () => {
  test('the owner: lock, decide and delete, chain delete, keyed on the owner, with the live fix items', async () => {
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, await res.json()]).toEqual([200, {
      success: true, agentVulnerabilities: { mode: 'delete', deleted: 2, keptShared: 1, keptProtected: 2 },
    }])
    expect(h.remediations).toHaveBeenCalledWith({
      where: { projectId: 'p1', status: { not: 'dismissed' } }, select: { findingIds: true },
    })
    expect(h.beginTransaction.mock.calls).toEqual([[{ timeout: DELETE_TX_TIMEOUT_MS }]])
    const key = { chainId: 'session-of-c1', userId: 'owner-1', projectId: 'p1' }
    expect(h.txRun.mock.calls).toEqual([
      [LOCK_CHAIN_QUERY, key],
      [DECIDE_AND_DELETE_QUERY, { ...key, fixItemFindingIds: ['agent-h', 'nuclei-9'] }],
      [CHAIN_DELETE_QUERY, key],
    ])
    // The keep mode's separate, best-effort chain delete does not run as well.
    expect(h.neo4jRun).not.toHaveBeenCalled()
    expect(order(h.agentFetch)).toBeLessThan(order(h.beginTransaction))
    expect(order(h.txRun, 2)).toBeLessThan(order(h.auditCreate))
    expect(order(h.auditCreate)).toBeLessThan(order(h.commit))
    expect(order(h.commit)).toBeLessThan(order(h.deleteSessionLogs))
    expect(order(h.deleteSessionLogs)).toBeLessThan(order(h.deleteMany))
    expect(h.rollback).not.toHaveBeenCalled()
    expect(h.deleteSessionLogs).toHaveBeenCalledWith('p1', 'session-of-c1')
    expect(h.deleteMany).toHaveBeenCalledWith({ where: { id: 'c1' } })
  })

  test('the audit row: what was deleted and how many were kept, in its own Prisma transaction', async () => {
    await del({ agentVulnerabilities: 'delete' })
    expect(h.transaction).toHaveBeenCalledOnce()
    expect(h.auditCreate).toHaveBeenCalledOnce()
    expect(h.auditCreate.mock.calls[0][0].data).toEqual({
      actorId: 'author-1',
      projectId: 'p1',
      permission: 'graph:edit',
      action: 'agent_vulnerabilities.deleted',
      targetType: 'conversation',
      targetId: 'c1',
      after: { conversationId: 'c1', deleted: ['agent-a', 'agent-b'], keptShared: 1, keptProtected: 2 },
      source: 'api',
    })
  })

  test('a manager collaborator\'s own chat: allowed; the graph is the owner\'s, the audit actor the person', async () => {
    h.requirePermission.mockResolvedValue(authFor(MANAGER, { signedIn: 'collab-m', effective: 'collab-m' }))
    const res = await del({ agentVulnerabilities: 'delete' })
    expect(res.status).toBe(200)
    expect(h.txRun.mock.calls.every(([, params]) => (params as Row).userId === 'owner-1')).toBe(true)
    expect(h.auditCreate.mock.calls[0][0].data.actorId).toBe('collab-m')
    // The run is stopped by its author, as before.
    expect(JSON.parse(h.agentFetch.mock.calls[0][1].body).user_id).toBe('author-1')
  })

  test('acting as the owner: the audit row names the admin and the account acted as', async () => {
    h.requirePermission.mockResolvedValue(authFor(OWNER, { signedIn: 'admin-1', effective: 'author-1' }))
    await del({ agentVulnerabilities: 'delete' })
    expect(h.auditCreate.mock.calls[0][0].data).toMatchObject({ actorId: 'admin-1', onBehalfOfUserId: 'author-1' })
  })

  test('nothing deleted (all shared or protected): no audit row, the counts still answered', async () => {
    decisions = [{ deleted: [], keptShared: ['agent-s'], keptProtected: ['agent-h'] }]
    const res = await del({ agentVulnerabilities: 'delete' })
    expect(await res.json()).toEqual({
      success: true, agentVulnerabilities: { mode: 'delete', deleted: 0, keptShared: 1, keptProtected: 1 },
    })
    expect(h.transaction).not.toHaveBeenCalled()
    expect(h.auditCreate).not.toHaveBeenCalled()
    expect(h.commit).toHaveBeenCalledOnce()
    expect(h.deleteMany).toHaveBeenCalledWith({ where: { id: 'c1' } })
  })

  test('a failed agent stop and a failed log cleanup are still reported beside the counts', async () => {
    h.agentFetch.mockResolvedValue(new Response('{}', { status: 502 }))
    h.deleteSessionLogs.mockRejectedValue(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }))
    const body = await (await del({ agentVulnerabilities: 'delete' })).json()
    expect(body.agentVulnerabilities.deleted).toBe(2)
    expect(body.warnings).toEqual([
      { step: 'agent_stop', code: 'agent_error', status: 502 },
      { step: 'log_cleanup', code: 'orchestrator_unreachable' },
    ])
  })

  test('the audit insert failing rolls the graph back: nothing deleted, the error to retry', async () => {
    h.auditCreate.mockRejectedValue(Object.assign(new Error('insert failed'), { code: 'P2010' }))
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, await res.json()]).toEqual([500, {
      error: 'Could not delete the session\'s findings: the session is kept, try again', code: 'P2010', step: 'graph_cleanup',
    }])
    expect(h.rollback).toHaveBeenCalledOnce()
    expect(h.commit).not.toHaveBeenCalled()
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
    expect(h.deleteMany).not.toHaveBeenCalled()
  })

  test('the row delete failing after the graph commit keeps the audit row: the deletion stays recorded', async () => {
    h.deleteMany.mockRejectedValue(Object.assign(new Error('pool timeout'), { code: 'P2024' }))
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, (await res.json()).code]).toEqual([500, 'P2024'])
    expect(h.auditCreate).toHaveBeenCalledOnce()
    await expect(h.transaction.mock.results[0].value).resolves.toBeUndefined()
    expect(h.commit).toHaveBeenCalledOnce()
    expect(h.rollback).not.toHaveBeenCalled()
  })

  test('the graph commit failing after the audit row: an error to retry (the row is the safe gap)', async () => {
    h.commit.mockImplementation(async () => {
      open = false
      throw Object.assign(new Error('commit lost'), { code: 'SessionExpired' })
    })
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, (await res.json()).code]).toEqual([500, 'SessionExpired'])
    expect(h.auditCreate).toHaveBeenCalledOnce()
    // A commit that failed closed the transaction: nothing is rolled back on top of it.
    expect(h.rollback).not.toHaveBeenCalled()
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
    expect(h.deleteMany).not.toHaveBeenCalled()
  })
})

describe('two deletes of the same session at once', () => {
  test('the first is audited exactly once; the second finds nothing, writes no row and answers success', async () => {
    // A decides and deletes; B, waiting on the chain lock, then finds nothing left (the real graph's answer
    // is pinned in sessionDelete.integration.test.ts). B removes the row first; A's row delete finds none.
    decisions = [
      { deleted: ['agent-a', 'agent-b'], keptShared: [], keptProtected: [] },
      { deleted: [], keptShared: [], keptProtected: [] },
    ]
    let releaseA!: () => void
    let aParked!: () => void
    const parked = new Promise<void>(resolve => { aParked = resolve })
    h.deleteSessionLogs.mockImplementationOnce(() => {
      aParked()
      return new Promise(resolve => { releaseA = () => resolve({ removed: true }) })
    })
    h.deleteMany.mockResolvedValueOnce({ count: 1 }).mockResolvedValueOnce({ count: 0 })

    const a = del({ agentVulnerabilities: 'delete' })
    await parked
    const b = await del({ agentVulnerabilities: 'delete' })
    releaseA()
    const resA = await a

    expect([b.status, await b.json()]).toEqual([200, {
      success: true, agentVulnerabilities: { mode: 'delete', deleted: 0, keptShared: 0, keptProtected: 0 },
    }])
    expect([resA.status, await resA.json()]).toEqual([200, {
      success: true, agentVulnerabilities: { mode: 'delete', deleted: 2, keptShared: 0, keptProtected: 0 },
    }])
    expect(h.auditCreate).toHaveBeenCalledOnce()
    expect(h.auditCreate.mock.calls[0][0].data.after.deleted).toEqual(['agent-a', 'agent-b'])
    expect(h.commit).toHaveBeenCalledTimes(2)
  })
})

describe('a failed graph transaction stops before the logs and the row', () => {
  test('a statement failing: an error with its code, rolled back, no log cleanup, the conversation kept', async () => {
    h.txRun.mockRejectedValue(Object.assign(new Error('lock wait on (:AttackChain {chain_id: "x"})'), {
      code: 'Neo.TransientError.Transaction.LockClientStopped',
    }))
    const res = await del({ agentVulnerabilities: 'delete' })
    const body = await res.json()
    expect([res.status, body]).toEqual([500, {
      error: 'Could not delete the session\'s findings: the session is kept, try again',
      code: 'Neo.TransientError.Transaction.LockClientStopped',
      step: 'graph_cleanup',
    }])
    expect(JSON.stringify(body)).not.toContain('AttackChain')
    expect(h.rollback).toHaveBeenCalledOnce()
    expect(h.auditCreate).not.toHaveBeenCalled()
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
    expect(h.deleteMany).not.toHaveBeenCalled()
  })

  test('the fix-item read failing: nothing is decided without it, so nothing is deleted', async () => {
    h.remediations.mockRejectedValue(Object.assign(new Error('pool timeout'), { code: 'P2024' }))
    const res = await del({ agentVulnerabilities: 'delete' })
    expect([res.status, (await res.json()).code]).toEqual([500, 'P2024'])
    expect(h.beginTransaction).not.toHaveBeenCalled()
    expect(h.deleteSessionLogs).not.toHaveBeenCalled()
    expect(h.deleteMany).not.toHaveBeenCalled()
  })

  test('an agent stop that failed before is carried in the error, so the person knows the run may go on', async () => {
    h.agentFetch.mockResolvedValue(new Response('{}', { status: 503 }))
    h.txRun.mockRejectedValue(Object.assign(new Error('x'), { code: 'ServiceUnavailable' }))
    const body = await (await del({ agentVulnerabilities: 'delete' })).json()
    expect(body.warnings).toEqual([{ step: 'agent_stop', code: 'agent_error', status: 503 }])
  })
})

/**
 * Freshness audit: the delete removed graph nodes (the chain, and with `delete` the findings) but
 * left the server's cached copy of the graph, so the Graph page drew them until the cache's TTL.
 */
describe("the project's cached graph", () => {
  beforeEach(() => {
    clearCache()
    setCached('p1', { nodes: [{ id: 'chain-node' }], links: [] })
  })

  test.each([
    ['keep', { agentVulnerabilities: 'keep' }],
    ['delete', { agentVulnerabilities: 'delete' }],
  ])('is dropped once the %s delete has written the graph', async (_mode, body) => {
    expect((await del(body)).status).toBe(200)
    expect(getCached('p1')).toBeNull()
  })

  test('is kept when the graph transaction failed and nothing was deleted', async () => {
    h.txRun.mockRejectedValue(Object.assign(new Error('x'), { code: 'ServiceUnavailable' }))
    expect((await del({ agentVulnerabilities: 'delete' })).status).toBe(500)
    expect(getCached('p1')).not.toBeNull()
  })
})
