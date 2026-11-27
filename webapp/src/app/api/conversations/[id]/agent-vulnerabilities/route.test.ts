/**
 * GET /api/conversations/[id]/agent-vulnerabilities, the keep-or-delete modal's preview:
 *   - the delete's guards: the conversation guard (author only, 404 otherwise), then agent:chat on the project;
 *   - `canDeleteFindings` is requireAlso(graph:edit) (the real one): the owner and a manager yes, a
 *     collaborator who may only chat no;
 *   - every read keys on the project's owner (the tenant), in a read-only session, with the live fix items;
 *   - the counts, and rows of id, name, severity and host only, for the owner and a collaborator alike;
 *   - a graph failure answers a code, never the Neo4j message.
 *
 * Guards, Prisma and Neo4j are doubles; the preview's mapping (lib/agentVulnerabilities) is the real one.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

type Row = Record<string, unknown>
const record = (row: Row) => ({ get: (k: string) => row[k] })

const h = vi.hoisted(() => ({
  requirePermission: vi.fn(),
  conversationGuard: vi.fn(),
  findUnique: vi.fn(),
  remediations: vi.fn(),
  run: vi.fn(),
  sessionOptions: vi.fn(),
}))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: (...a: unknown[]) => h.requirePermission(...a),
}))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: async () => ({ userId: 'author-1' }),
  requireConversationAccess: (...a: unknown[]) => h.conversationGuard(...a),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    conversation: { findUnique: (...a: unknown[]) => h.findUnique(...a) },
    remediation: { findMany: (...a: unknown[]) => h.remediations(...a) },
  },
}))
vi.mock('../../../graph/neo4j', () => ({
  getGraphSession: (opts: unknown) => {
    h.sessionOptions(opts)
    return { run: (...a: unknown[]) => h.run(...a), close: async () => {} }
  },
}))

import { GET } from './route'
import { CHAIN_COUNTS_QUERY, PREVIEW_QUERY, PREVIEW_ROW_CAP } from '@/lib/agentVulnerabilities/sessionDelete'

const OWNER = { project: { id: 'p1', userId: 'owner-1' }, level: 'owner', toggles: { rawData: true }, via: 'owner' }
const CHAT_ONLY = { project: { id: 'p1', userId: 'owner-1' }, level: 'write', toggles: { rawData: false, useAgent: true, manage: false }, via: 'share' }
const MANAGER = { project: { id: 'p1', userId: 'owner-1' }, level: 'write', toggles: { rawData: true, useAgent: true, manage: true }, via: 'share' }

const authFor = (access: object, held = ['agent:chat', 'graph:edit']) => ({
  session: { userId: 'author-1', role: 'standard' },
  effective: { userId: 'author-1' },
  permission: 'agent:chat',
  capabilities: { has: (p: string) => held.includes(p) },
  access,
})

const get = () => GET(new NextRequest('http://x/api/conversations/c1/agent-vulnerabilities'), { params: Promise.resolve({ id: 'c1' }) })

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  h.conversationGuard.mockReset().mockResolvedValue({ conversation: { id: 'c1', userId: 'author-1', projectId: 'p1' } })
  h.findUnique.mockReset().mockResolvedValue({ sessionId: 'session-of-c1', userId: 'author-1', projectId: 'p1' })
  h.remediations.mockReset().mockResolvedValue([{ findingIds: ['agent-h'] }])
  h.sessionOptions.mockReset()
  h.requirePermission.mockReset().mockResolvedValue(authFor(OWNER))
  h.run.mockReset().mockImplementation(async (query: string) => {
    if (query === CHAIN_COUNTS_QUERY) return { records: [record({ steps: 14, findings: 9 })] }
    return {
      records: [record({
        total: 3, shared: 1, protected: 0, deletableCount: 2,
        rows: [
          // A field beyond the four (evidence quotes the target's response) never reaches the answer.
          { id: 'agent-1', name: 'SQL injection in id', severity: 'high', host: 'api.example.test', evidence: 'raw response' },
          { id: 'agent-2', name: null, severity: 7, host: 'api.example.test' },
        ],
      })],
    }
  })
})

const EXPECTED_PREVIEW = {
  chain: { steps: 14, findings: 9 },
  agentVulnerabilities: {
    total: 3, exclusive: 2, shared: 1, protected: 0, deletable: 2,
    rows: [
      { id: 'agent-1', name: 'SQL injection in id', severity: 'high', host: 'api.example.test' },
      { id: 'agent-2', name: null, severity: null, host: 'api.example.test' },
    ],
  },
}

describe('who may open the preview, and canDeleteFindings', () => {
  test.each([
    ['the owner', authFor(OWNER), true],
    ['a manager collaborator (M), their own chat', authFor(MANAGER), true],
    ['a collaborator with Use AI agent only (W+A)', authFor(CHAT_ONLY), false],
    ['an owner whose set lacks graph:edit', authFor(OWNER, ['agent:chat']), false],
  ])('%s: 200, canDeleteFindings %s, the same counts and rows', async (_name, auth, canDelete) => {
    h.requirePermission.mockResolvedValue(auth)
    const res = await get()
    expect([res.status, await res.json()]).toEqual([200, { canDeleteFindings: canDelete, ...EXPECTED_PREVIEW }])
    expect(h.requirePermission).toHaveBeenCalledWith(expect.anything(), 'agent:chat', { projectId: 'p1' })
  })

  test('not the author: the conversation guard\'s 404, nothing read', async () => {
    h.conversationGuard.mockResolvedValue(NextResponse.json({ error: 'Not found' }, { status: 404 }))
    expect((await get()).status).toBe(404)
    expect(h.requirePermission).not.toHaveBeenCalled()
    expect(h.run).not.toHaveBeenCalled()
    expect(h.remediations).not.toHaveBeenCalled()
  })

  test('agent:chat refused (an admin acting as a collaborator, a reader): its 403, nothing read', async () => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Forbidden', code: 'forbidden', permission: 'agent:chat' }, { status: 403 }))
    expect((await get()).status).toBe(403)
    expect(h.run).not.toHaveBeenCalled()
    expect(h.remediations).not.toHaveBeenCalled()
  })

  test('the conversation gone between the guard and the read: 404', async () => {
    h.findUnique.mockResolvedValue(null)
    expect((await get()).status).toBe(404)
    expect(h.run).not.toHaveBeenCalled()
  })
})

describe('what is read', () => {
  test('a collaborator\'s chat: read in the owner\'s graph (the tenant), read-only, with the live fix items', async () => {
    h.requirePermission.mockResolvedValue(authFor(CHAT_ONLY))
    await get()
    expect(h.sessionOptions).toHaveBeenCalledWith({ readOnly: true })
    const key = { chainId: 'session-of-c1', userId: 'owner-1', projectId: 'p1' }
    expect(h.run.mock.calls).toEqual([
      [CHAIN_COUNTS_QUERY, key],
      [PREVIEW_QUERY, { ...key, fixItemFindingIds: ['agent-h'], rowCap: PREVIEW_ROW_CAP }],
    ])
    expect(h.remediations).toHaveBeenCalledWith({
      where: { projectId: 'p1', status: { not: 'dismissed' } }, select: { findingIds: true },
    })
  })

  test('the preview query projects id, name, severity and host only, at most 50 rows', () => {
    expect(PREVIEW_ROW_CAP).toBe(50)
    expect(PREVIEW_QUERY).toContain('{id: v.id, name: v.name, severity: v.severity, host: v.host}')
    expect(PREVIEW_QUERY).not.toMatch(/v\.(evidence|description|agent_)/)
  })

  test('a graph failure: 500 with the Neo4j code, never its message', async () => {
    h.run.mockRejectedValue(Object.assign(new Error('MATCH (v {host: "api.example.test"}) failed'), { code: 'Neo.TransientError.General.DatabaseUnavailable' }))
    const res = await get()
    const body = await res.json()
    expect([res.status, body]).toEqual([500, {
      error: 'Could not read the vulnerabilities the agent found in this session',
      code: 'Neo.TransientError.General.DatabaseUnavailable',
    }])
  })
})
