/**
 * POST /api/internal/agent/testing-mode: what the agent binds at the start of every run. A session is
 * white-box only when its mode row is the run person's, on the run's project, the person still holds
 * agent:white_box (read fresh by the real can()), and the pinned snapshot is ready; a lost permission or a
 * removed snapshot is a refusal the agent turns into "code tools off", never black-box silently.
 *
 * Prisma is a double; the registry, the built-in sets, projectAccess() and can() are the real ones.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'

const KEY = 'internal-key-for-test'
vi.stubEnv('INTERNAL_API_KEY', KEY)
vi.stubEnv('AUTH_SECRET', 'b'.repeat(64))

type Row = Record<string, unknown>
const db = vi.hoisted(() => ({
  users: new Map<string, Record<string, unknown>>(),
  projects: new Map<string, { id: string; userId: string }>(),
  modes: new Map<string, Record<string, unknown>>(),
  snaps: new Map<string, Record<string, unknown>>(),
  instance: null as Record<string, unknown> | null,
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    user: { findUnique: async ({ where }: { where: { id: string } }) => db.users.get(where.id) ?? null },
    instanceSettings: { findUnique: async () => (db.instance ? { ...db.instance } : null) },
    permissionSet: { findMany: async () => [] },
    project: { findUnique: async ({ where }: { where: { id: string } }) => db.projects.get(where.id) ?? null },
    projectCollaborator: { findUnique: async () => null },
    projectBreakGlass: { findFirst: async () => null },
    agentSessionMode: { findUnique: async ({ where }: { where: { sessionId: string } }) => db.modes.get(where.sessionId) ?? null },
    codeSnapshot: { findUnique: async ({ where }: { where: { id: string } }) => db.snaps.get(where.id) ?? null },
    auditLog: { create: async () => ({ id: 'row' }) },
  },
}))

import { POST } from './route'
import { setFlagsForTests } from '@/lib/authz/flags'
import { clearCapabilityCachesForTests } from '@/lib/authz/capabilities'
import { clearInstanceRootCacheForTests } from '@/lib/authz/root'
import { clearPrincipalCacheForTests } from '@/lib/authz/principal'
import { clearSharingPolicyCacheForTests } from '@/lib/authz/sharingPolicy'

const PATH = '/api/internal/agent/testing-mode'
const MANIFEST = 'a'.repeat(64)

function account(id: string, over: Row = {}): Row {
  return {
    id, email: `${id}@e2e.local`, name: id, role: 'standard', password: 'hash', createdAt: new Date(0), legacyGrants: [],
    status: 'active', sessionVersion: 0, mustChangePassword: false, adminProfileId: null, lastLoginAt: null,
    permissionSets: [], permissionOverrides: [], ...over,
  }
}

function req(body: unknown, headers: Record<string, string> = { 'x-internal-key': KEY }): NextRequest {
  return new NextRequest(`http://localhost:3000${PATH}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
  })
}

async function ask(over: Row = {}) {
  const res = await POST(req({ userId: 'alice', projectId: 'P-alice', sessionId: 'sess-1', ...over }))
  return { status: res.status, body: await res.json() }
}

beforeEach(() => {
  db.users.clear()
  db.users.set('alice', account('alice'))
  db.users.set('bob', account('bob'))
  db.projects.clear()
  db.projects.set('P-alice', { id: 'P-alice', userId: 'alice' })
  db.modes.clear()
  db.modes.set('sess-1', { sessionId: 'sess-1', projectId: 'P-alice', userId: 'alice', mode: 'white_box', snapshotId: 'snap1' })
  db.snaps.clear()
  db.snaps.set('snap1', { id: 'snap1', projectId: 'P-alice', status: 'ready', manifestSha256: MANIFEST, label: 'lab/app',
                          commitSha: '', briefStatus: 'ready' })
  db.instance = { rootUserId: null, rootConfirmedAt: null, rootAssignedBy: null, defaultMemberSetId: null }
  setFlagsForTests({ identity: true, permissions: true })
  clearCapabilityCachesForTests()
  clearInstanceRootCacheForTests()
  clearPrincipalCacheForTests()
  clearSharingPolicyCacheForTests()
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'info').mockImplementation(() => {})
})
afterEach(() => {
  setFlagsForTests(null)
  vi.restoreAllMocks()
  vi.stubEnv('WHITE_BOX_ENABLED', '')
})

describe('internal testing-mode check', () => {
  test('the internal key only', async () => {
    const res = await POST(req({ userId: 'alice', projectId: 'P-alice', sessionId: 'sess-1' }, {}))
    expect(res.status).toBe(401)
  })

  test('the owner of a white-box session gets the pinned, ready snapshot', async () => {
    const { status, body } = await ask()
    expect(status).toBe(200)
    expect(body).toEqual({ mode: 'white_box', snapshot: { id: 'snap1', label: 'lab/app', commitSha: '', manifestSha256: MANIFEST, briefStatus: 'ready' },
                           upgradedAfterIterations: 0 })
  })

  test('no row, a black-box row, another person or another project is black-box', async () => {
    expect((await ask({ sessionId: 'sess-unknown' })).body).toEqual({ mode: 'black_box' })
    db.modes.set('sess-2', { sessionId: 'sess-2', projectId: 'P-alice', userId: 'alice', mode: 'black_box', snapshotId: null })
    expect((await ask({ sessionId: 'sess-2' })).body).toEqual({ mode: 'black_box' })
    expect((await ask({ userId: 'bob' })).body).toEqual({ mode: 'black_box' })
    db.projects.set('P-other', { id: 'P-other', userId: 'alice' })
    expect((await ask({ projectId: 'P-other' })).body).toEqual({ mode: 'black_box' })
  })

  test('a person who lost agent:white_box is refused, not silently black-box', async () => {
    db.users.set('alice', account('alice', { permissionOverrides: [{ permission: 'agent:white_box', effect: 'deny', expiresAt: null, reason: null }] }))
    clearPrincipalCacheForTests()
    clearCapabilityCachesForTests()
    const { body } = await ask()
    expect(body.mode).toBe('white_box')
    expect(body.refused.message).toMatch(/agent:white_box/)
    expect(body.snapshot).toBeUndefined()
  })

  test('a removed or unready snapshot is refused', async () => {
    db.snaps.delete('snap1')
    expect((await ask()).body.refused.code).toBe('source_code_removed')
    db.snaps.set('snap1', { id: 'snap1', projectId: 'P-alice', status: 'indexing', manifestSha256: '' })
    expect((await ask()).body.refused.code).toBe('source_code_not_ready')
    db.snaps.set('snap1', { id: 'snap1', projectId: 'P-other', status: 'ready', manifestSha256: MANIFEST })
    expect((await ask()).body.refused.code).toBe('source_code_removed')
  })

  test('a disabled account is refused; the switch off answers black-box', async () => {
    db.users.set('alice', account('alice', { status: 'disabled' }))
    clearPrincipalCacheForTests()
    expect((await ask()).body.refused.code).toBe('account_inactive')
    vi.stubEnv('WHITE_BOX_ENABLED', 'false')
    expect((await ask()).body).toEqual({ mode: 'black_box' })
  })

  test('a malformed body is a 400', async () => {
    expect((await ask({ sessionId: '' })).status).toBe(400)
    expect((await ask({ userId: 5 })).status).toBe(400)
  })

  test('the iteration count at the switch tells an upgrade from white-box from the start (review 2026-11-28)', async () => {
    db.modes.set('sess-1', { sessionId: 'sess-1', projectId: 'P-alice', userId: 'alice', mode: 'white_box', snapshotId: 'snap1',
                             history: [{ mode: 'white_box', snapshotId: 'snap1', afterIterations: 7 }] })
    expect((await ask()).body.upgradedAfterIterations).toBe(7)
    db.modes.set('sess-1', { sessionId: 'sess-1', projectId: 'P-alice', userId: 'alice', mode: 'white_box', snapshotId: 'snap1',
                             history: [{ mode: 'white_box', snapshotId: 'snap1', afterIterations: 0 }] })
    expect((await ask()).body.upgradedAfterIterations).toBe(0)
  })
})
