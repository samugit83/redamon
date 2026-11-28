/**
 * PUT /api/projects/[id]/agent-sessions/[sid]/testing-mode: a person switches THEIR OWN session to
 * white-box. The session id comes from the browser, so another person's conversation (or mode row)
 * is refused; the server pins the project's current ready snapshot; white -> black is refused; the
 * change and its audit row commit together.
 *
 * The permission guard is a double (its own tests live in lib/authz); sessionTicketRefusal is real.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const h = vi.hoisted(() => ({
  conversations: new Map<string, { userId: string; projectId: string; iterationCount?: number }>(),
  modes: new Map<string, Record<string, unknown>>(),
  source: null as null | { currentSnapshotId: string | null },
  snaps: new Map<string, Record<string, unknown>>(),
  audit: [] as Array<Record<string, unknown>>,
  person: 'alice',
  allowed: true,
  actingAs: false,
}))

vi.mock('@/lib/authz/guards', () => ({
  requirePermission: vi.fn(async (_req: unknown, permission: string) => (h.allowed
    ? { permission, effective: { userId: h.person }, session: { userId: h.person }, access: { level: 'owner', project: { id: 'P1', userId: 'alice' } } }
    : NextResponse.json({ code: 'forbidden', permission }, { status: 403 }))),
}))
vi.mock('@/lib/authz/actAsRefusals', () => ({
  refuseWhileActingAs: vi.fn(async () => (h.actingAs ? NextResponse.json({ code: 'not_while_acting_as' }, { status: 403 }) : null)),
}))
vi.mock('@/lib/auditActor', () => ({ auditActorOf: () => ({ actorId: h.person }), sessionActor: () => ({}) }))
vi.mock('@/lib/audit', () => ({ writeAuditTx: async (_tx: unknown, row: Record<string, unknown>) => { h.audit.push(row) } }))
vi.mock('@/lib/auditForward', () => ({ auditedTransaction: async (p: unknown, fn: (tx: unknown) => unknown) => fn(p) }))
vi.mock('@/lib/prisma', () => {
  const prisma = {
    conversation: { findUnique: async ({ where }: { where: { sessionId: string } }) => h.conversations.get(where.sessionId) ?? null },
    agentSessionMode: {
      findUnique: async ({ where }: { where: { sessionId: string } }) => h.modes.get(where.sessionId) ?? null,
      upsert: async ({ where, create, update }: { where: { sessionId: string }; create: Record<string, unknown>; update: Record<string, unknown> }) => {
        const row = h.modes.get(where.sessionId)
        h.modes.set(where.sessionId, row ? { ...row, ...update } : { ...create })
      },
    },
    projectCodeSource: { findUnique: async () => h.source },
    codeSnapshot: { findUnique: async ({ where }: { where: { id: string } }) => h.snaps.get(where.id) ?? null },
  }
  return { default: prisma }
})

import { GET, PUT } from './route'

const MANIFEST = 'b'.repeat(64)
const params = (sid = 'sess-1') => ({ params: Promise.resolve({ id: 'P1', sid }) })
const put = (mode: string, sid = 'sess-1') => PUT(new NextRequest(`http://localhost/api/projects/P1/agent-sessions/${sid}/testing-mode`, {
  method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode }),
}), params(sid))

beforeEach(() => {
  h.conversations.clear()
  h.modes.clear()
  h.snaps.clear()
  h.audit = []
  h.person = 'alice'
  h.allowed = true
  h.actingAs = false
  h.source = { currentSnapshotId: 'snap1' }
  h.snaps.set('snap1', { id: 'snap1', label: 'lab/app', commitSha: '', manifestSha256: MANIFEST, status: 'ready', briefStatus: 'ready' })
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('switching a session to white-box', () => {
  test('a new session pins the current ready snapshot, audited', async () => {
    const res = await put('white_box')
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ mode: 'white_box', changed: true, snapshotId: 'snap1', sha7: 'bbbbbbb' })
    expect(h.modes.get('sess-1')).toMatchObject({ userId: 'alice', projectId: 'P1', mode: 'white_box', snapshotId: 'snap1' })
    expect(h.audit).toEqual([expect.objectContaining({ action: 'agent.white_box_enabled', targetId: 'sess-1', projectId: 'P1' })])
  })

  test('a running conversation can be upgraded and records how far it got', async () => {
    h.conversations.set('sess-1', { userId: 'alice', projectId: 'P1', iterationCount: 7 })
    await put('white_box')
    const history = h.modes.get('sess-1')!.history as Array<Record<string, unknown>>
    expect(history[0]).toMatchObject({ mode: 'white_box', afterIterations: 7 })
  })

  test("another person's conversation or mode row is refused", async () => {
    h.conversations.set('sess-1', { userId: 'bob', projectId: 'P1' })
    let res = await put('white_box')
    expect(res.status).toBe(403)
    expect((await res.json()).code).toBe('session_not_yours')
    h.conversations.clear()
    h.modes.set('sess-1', { sessionId: 'sess-1', userId: 'bob', projectId: 'P1', mode: 'black_box', history: [] })
    res = await put('white_box')
    expect(res.status).toBe(403)
    expect(h.audit).toEqual([])
  })

  test('white -> black is refused; an idempotent switch changes nothing', async () => {
    await put('white_box')
    h.audit = []
    let res = await put('black_box')
    expect(res.status).toBe(409)
    expect((await res.json()).code).toBe('downgrade_refused')
    res = await put('white_box')
    expect(await res.json()).toMatchObject({ changed: false })
    expect(h.audit).toEqual([])
  })

  test('no source code or an unready snapshot is a 409 naming why', async () => {
    h.source = null
    let res = await put('white_box')
    expect(res.status).toBe(409)
    expect((await res.json()).code).toBe('no_source_code')
    h.source = { currentSnapshotId: 'snap1' }
    h.snaps.set('snap1', { id: 'snap1', status: 'indexing', manifestSha256: '' })
    res = await put('white_box')
    expect((await res.json()).code).toBe('source_code_not_ready')
  })

  test('the permission guard decides first', async () => {
    h.allowed = false
    const res = await put('white_box')
    expect(res.status).toBe(403)
    expect(h.modes.size).toBe(0)
  })

  test('GET reports black-box unless a white-box row of this project exists', async () => {
    let res = await GET(new NextRequest('http://localhost/x'), params())
    expect(await res.json()).toMatchObject({ mode: 'black_box' })
    await put('white_box')
    h.source = { currentSnapshotId: 'snap2' }
    res = await GET(new NextRequest('http://localhost/x'), params())
    expect(await res.json()).toMatchObject({ mode: 'white_box', snapshot: { id: 'snap1', sha7: 'bbbbbbb' }, newerAvailable: true })
  })

  test('a malformed session id or mode is a 400', async () => {
    expect((await put('white_box', 'a\nb')).status).toBe(400)
    expect((await put('purple')).status).toBe(400)
  })

  test('an admin acting as the person cannot switch a session (act-as is Read only; review 2026-11-28)', async () => {
    h.actingAs = true
    const res = await put('white_box')
    expect(res.status).toBe(403)
    expect((await res.json()).code).toBe('not_while_acting_as')
    expect(h.modes.size).toBe(0)
    expect(h.audit).toEqual([])
  })
})
