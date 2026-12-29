/**
 * GET /api/auth/me and the Root (step 2.5, ID-10, ID-03): with the identity switch on every
 * account gets its `accountType` (root, admin, member) and every admin gets `rbac.root`, what
 * the header's Root banner shows: who Root is, whether the host confirmed it, and when an
 * automatic choice was made; `null` when the instance has no Root. A failed Root read never
 * fails the session: the two fields are left out and the failure logged. With the switch off
 * the answer is exactly the one before (no field, no read).
 *
 * Run: npx vitest run --no-file-parallelism src/app/api/auth/me/route.root.test.ts
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'

vi.stubEnv('AUTH_SECRET', 'f'.repeat(64))

type Row = Record<string, unknown>
const h = vi.hoisted(() => ({
  jar: {} as { auth?: string },
  users: [] as Record<string, unknown>[],
  instance: null as Record<string, unknown> | null,
  audit: [] as Record<string, unknown>[],
  instanceReads: 0,
  auditWheres: [] as Record<string, unknown>[],
  failInstance: false,
}))
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) => (name === 'redamon-auth' && h.jar.auth ? { value: h.jar.auth } : undefined),
    delete: () => {},
  })),
}))
const pick = (row: Row, select?: Row) =>
  select ? Object.fromEntries(Object.keys(select).filter((k) => select[k]).map((k) => [k, row[k]])) : { ...row }
vi.mock('@/lib/prisma', () => ({
  default: {
    user: {
      findUnique: async ({ where, select }: { where: { id: string }; select?: Row }) => {
        const r = h.users.find((u) => u.id === where.id)
        return r ? pick(r, select) : null
      },
    },
    instanceSettings: {
      findUnique: async ({ select }: { select?: Row }) => {
        h.instanceReads++
        if (h.failInstance) throw Object.assign(new Error('boom'), { code: 'P1001' })
        return h.instance && pick(h.instance, select)
      },
    },
    auditLog: {
      findFirst: async ({ where, orderBy }: { where: Row; orderBy: Row }) => {
        expect(orderBy).toEqual({ createdAt: 'desc' })
        h.auditWheres.push(where)
        const rows = h.audit.filter((r) => r.action === where.action && r.targetType === where.targetType && r.targetId === where.targetId)
          .sort((a, b) => (b.createdAt as Date).getTime() - (a.createdAt as Date).getTime())
        return rows[0] ? { createdAt: rows[0].createdAt } : null
      },
    },
  },
}))
vi.mock('@/lib/authz/updateReview', () => ({ pendingLegacyGrantCount: async () => 0 }))

import { createToken } from '@/lib/auth'
import { setFlagsForTests } from '@/lib/authz/flags'
import { clearPrincipalCacheForTests } from '@/lib/authz/principal'
import { clearInstanceRootCacheForTests, invalidateInstanceRoot } from '@/lib/authz/root'
import { GET } from './route'

// Step 3.12 (PE-21) adds what the person may use and the switch states to every answer, beside the
// fields below; their values are pinned in route.capabilities.test.ts.
const STEP_312 = { capabilities: expect.any(Array), flags: expect.any(Object) }
const T = new Date('2026-01-01T00:00:00.000Z')
const CHOSEN = new Date('2026-11-12T08:30:00.000Z')
const account = (id: string, role: string, email: string) => ({
  id, name: id, email, role, password: 'h', createdAt: T, legacyGrants: [], status: 'active', sessionVersion: 0,
  mustChangePassword: false, adminProfileId: null, lastLoginAt: null,
})

async function me(id: string) {
  const row = h.users.find((u) => u.id === id)!
  h.jar.auth = await createToken(id, String(row.role))
  const res = await GET()
  expect(res.status).toBe(200)
  return res.json()
}

beforeEach(() => {
  h.users = [
    account('root-1', 'admin', 'root@e2e.local'),
    account('admin-2', 'admin', 'adm2@e2e.local'),
    account('member-1', 'standard', 'mem@e2e.local'),
  ]
  h.instance = { id: 'instance', rootUserId: 'root-1', rootConfirmedAt: null, rootAssignedBy: 'automatic' }
  h.audit = [
    { action: 'system.rbac_root_assigned', targetType: 'user', targetId: 'root-1', createdAt: new Date('2026-11-01T00:00:00Z') },
    { action: 'system.rbac_root_assigned', targetType: 'user', targetId: 'root-1', createdAt: CHOSEN },
    { action: 'system.rbac_root_assigned', targetType: 'user', targetId: 'admin-2', createdAt: new Date('2026-11-20T00:00:00Z') },
  ]
  h.instanceReads = 0
  h.auditWheres = []
  h.failInstance = false
  h.jar = {}
  setFlagsForTests({ identity: true })
  clearPrincipalCacheForTests()
  clearInstanceRootCacheForTests()
})
afterEach(() => {
  setFlagsForTests(null)
  vi.restoreAllMocks()
})

describe('GET /api/auth/me with the identity switch on', () => {
  test('Root: account type root, and the unconfirmed Root it is, with the date it was chosen', async () => {
    const body = await me('root-1')
    expect(body.accountType).toBe('root')
    expect(body.rbac.root).toEqual({ email: 'root@e2e.local', confirmed: false, chosenAt: CHOSEN.toISOString() })
  })

  test('another admin: account type admin, and the same Root', async () => {
    const body = await me('admin-2')
    expect(body).toMatchObject({ id: 'admin-2', role: 'admin', accountType: 'admin' })
    expect(body.rbac).toEqual({
      compat: false, legacyGrantsPending: 0, identity: true,
      root: { email: 'root@e2e.local', confirmed: false, chosenAt: CHOSEN.toISOString() },
    })
  })

  test('a confirmed Root: confirmed, no date needed', async () => {
    h.instance!.rootConfirmedAt = T
    h.instance!.rootAssignedBy = 'host'
    expect((await me('admin-2')).rbac.root).toEqual({ email: 'root@e2e.local', confirmed: true, chosenAt: null })
  })

  test('no Root (none chosen, a dangling id, or a demoted one): rbac.root is null', async () => {
    h.instance = null
    expect((await me('admin-2')).rbac.root).toBeNull()
    clearInstanceRootCacheForTests()
    h.instance = { id: 'instance', rootUserId: 'gone', rootConfirmedAt: T, rootAssignedBy: 'host' }
    expect((await me('admin-2')).rbac.root).toBeNull()
  })

  test('a member: account type member, no rbac block, and no Root read', async () => {
    const body = await me('member-1')
    expect(body).toEqual({ id: 'member-1', name: 'member-1', email: 'mem@e2e.local', role: 'standard', accountType: 'member', ...STEP_312 })
    expect(h.instanceReads).toBe(0)
  })

  test('the Root is cached: two admin page loads, one read', async () => {
    await me('admin-2')
    await me('root-1')
    expect(h.instanceReads).toBe(1)
  })

  test('the date of the choice is read through the audit index (target type, target id, time)', async () => {
    await me('admin-2')
    expect(h.auditWheres).toEqual([{ action: 'system.rbac_root_assigned', targetType: 'user', targetId: 'root-1' }])
  })

  test('the date is cached with the Root: two admin page loads, one audit read; a Root change reads both again', async () => {
    await me('admin-2')
    await me('root-1')
    expect([h.instanceReads, h.auditWheres.length]).toEqual([1, 1])
    invalidateInstanceRoot()
    expect((await me('admin-2')).rbac.root.chosenAt).toBe(CHOSEN.toISOString())
    expect([h.instanceReads, h.auditWheres.length]).toEqual([2, 2])
  })

  test('RBAC_AUTHZ_CACHE_MS=0: every admin page load reads the Root and its date', async () => {
    vi.stubEnv('RBAC_AUTHZ_CACHE_MS', '0')
    try {
      await me('admin-2')
      await me('admin-2')
      expect([h.instanceReads, h.auditWheres.length]).toEqual([2, 2])
    } finally {
      vi.stubEnv('RBAC_AUTHZ_CACHE_MS', '')
    }
  })

  test('a failed Root read answers the account without the two fields and logs it', async () => {
    h.failInstance = true
    const err = vi.spyOn(console, 'error').mockImplementation(() => {})
    const body = await me('admin-2')
    expect(body).not.toHaveProperty('accountType')
    expect(body.rbac).toEqual({ compat: false, legacyGrantsPending: 0, identity: true })
    expect(String(err.mock.calls[0]?.[0])).toMatch(/^\[rbac\] could not read the Root: P1001/)
  })
})

describe('the development keys that this server trusts', () => {
  // 32 bytes that nobody signs with: only the public half is named here.
  const key = (keyId: string, notAfter: Date) => ({ keyId, publicKey: Buffer.alloc(32, 7).toString('base64'), notAfter: notAfter.toISOString().replace(/\.\d{3}Z$/, 'Z') })
  const inDays = (n: number) => new Date(Date.now() + n * 86_400_000)
  afterEach(() => { vi.stubEnv('REDAMON_CORE_DEV_KEYS', '') })

  test('are told to every admin by id, whatever the switch, and to no member', async () => {
    vi.stubEnv('REDAMON_CORE_DEV_KEYS', JSON.stringify([key('0123456789abcdef', inDays(3))]))
    expect((await me('admin-2')).rbac.coreDevKeys).toEqual(['0123456789abcdef'])
    expect(await me('member-1')).not.toHaveProperty('rbac')
    setFlagsForTests({ identity: false })
    expect((await me('root-1')).rbac.coreDevKeys).toEqual(['0123456789abcdef'])
  })

  test('are not told when there are none, or when none of them works any more', async () => {
    expect((await me('admin-2')).rbac).not.toHaveProperty('coreDevKeys')
    vi.stubEnv('REDAMON_CORE_DEV_KEYS', JSON.stringify([key('0123456789abcdef', inDays(-1))]))
    expect((await me('admin-2')).rbac).not.toHaveProperty('coreDevKeys')
  })
})

describe('GET /api/auth/me with the switch off', () => {
  test('the answer before the switch existed: no account type, no Root, nothing read', async () => {
    setFlagsForTests({ identity: false })
    expect(await me('root-1')).toEqual({
      id: 'root-1', name: 'root-1', email: 'root@e2e.local', role: 'admin', ...STEP_312, rbac: { compat: false, legacyGrantsPending: 0 },
    })
    expect(await me('member-1')).toEqual({ id: 'member-1', name: 'member-1', email: 'mem@e2e.local', role: 'standard', ...STEP_312 })
    expect(h.instanceReads).toBe(0)
  })
})
