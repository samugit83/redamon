import { beforeEach, describe, expect, test, vi } from 'vitest'

const db = vi.hoisted(() => ({ findUnique: vi.fn(), create: vi.fn(), query: vi.fn(), audit: vi.fn() }))
vi.mock('@/lib/prisma', () => ({ default: { oidcIdentity: { findUnique: db.findUnique } } }))
vi.mock('@/lib/auditForward', () => ({
  auditedTransaction: (_db: unknown, fn: (tx: unknown) => Promise<unknown>) => fn({ user: { create: db.create }, $queryRaw: db.query }),
}))
vi.mock('@/lib/audit', () => ({ writeAuditTx: db.audit }))

import { resolveOidcAccount } from './oidcAccounts'

const identity = { iss: 'https://idp.example.test', sub: 'stable-subject', email: 'Member@Example.TEST', email_verified: true }
const account = { id: 'oidc-user', status: 'active', role: 'standard', sessionVersion: 0, mustChangePassword: false }

beforeEach(() => {
  vi.resetAllMocks()
  db.query.mockResolvedValue([])
  db.create.mockResolvedValue(account)
})

describe('OIDC account binding', () => {
  test('provisions a passwordless standard member and records the audit in the same transaction', async () => {
    expect(await resolveOidcAccount(identity)).toEqual(account)
    expect(db.create).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({
      email: 'member@example.test', role: 'standard', password: '', oidcIdentity: { create: { issuer: identity.iss, subject: identity.sub } },
    }) }))
    expect(db.audit).toHaveBeenCalledWith(expect.objectContaining({ user: { create: db.create } }), expect.objectContaining({
      action: 'user.oidc_provisioned', targetId: account.id,
    }))
  })

  test('never binds a new identity to an existing account, even with verified email', async () => {
    db.query.mockResolvedValue([{ id: 'existing-user' }])
    expect(await resolveOidcAccount(identity)).toBeNull()
    expect(db.create).not.toHaveBeenCalled()
    expect(db.audit).not.toHaveBeenCalled()
  })

  test('an unverified email cannot provision an account', async () => {
    expect(await resolveOidcAccount({ ...identity, email_verified: false })).toBeNull()
    expect(db.query).not.toHaveBeenCalled()
    expect(db.create).not.toHaveBeenCalled()
  })

  test('the same issuer and subject names the account even when the email changes', async () => {
    db.findUnique.mockResolvedValue({ user: account })
    expect(await resolveOidcAccount({ ...identity, email: 'changed@example.test' })).toEqual(account)
    expect(db.findUnique).toHaveBeenCalledWith(expect.objectContaining({
      where: { issuer_subject: { issuer: identity.iss, subject: identity.sub } },
    }))
    expect(db.query).not.toHaveBeenCalled()
  })

  test.each([{ status: 'disabled' }, { status: 'invited' }, { mustChangePassword: true }])('an existing account with %j cannot sign in', async fields => {
    db.findUnique.mockResolvedValue({ user: { ...account, ...fields } })
    expect(await resolveOidcAccount(identity)).toBeNull()
    expect(db.create).not.toHaveBeenCalled()
  })
})
