/**
 * `spendsOwnCredentials` (the chat drawer's early ticket mint): true exactly where the ws-ticket route
 * writes no `credits.used` row, i.e. the ticket's tenant (the project's owner) is the person. Every
 * access projectAccess() can answer is read through `myAccessView`, as the project GET sends it.
 *
 * Run: npx vitest run --no-file-parallelism src/lib/readOnlyProject.spend.test.ts
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { myAccessView, type ProjectAccess } from '@/lib/authz/projectAccess'
import { spendsOwnCredentials } from './readOnlyProject'

const project = { id: 'P1', userId: 'alice' }
const ALL_TOGGLES = { rawData: true, runScans: true, useAgent: true, exploit: true, manage: true }

/** Each answer of projectAccess(), with the person it was asked for. */
const ACCESSES: Array<[string, string, ProjectAccess]> = [
  ['the owner', 'alice', { project, level: 'owner', toggles: { rawData: true }, via: 'owner' }],
  ['a co-owner (Read + Write with every toggle)', 'bob', { project, level: 'write', toggles: ALL_TOGGLES, via: 'share' }],
  ['a Read share', 'bob', { project, level: 'read', toggles: { rawData: true }, via: 'share' }],
  ['break-glass', 'root', { project, level: 'read', toggles: { rawData: true }, via: 'break_glass' }],
  ['oversight', 'admin', { project, level: 'read', toggles: { rawData: false }, via: 'oversight' }],
]

describe('spendsOwnCredentials', () => {
  test.each(ACCESSES)('%s: as the ticket route decides (no credits.used row only when the tenant is the person)', (_who, person, access) => {
    const tenantIsPerson = access.project.userId === person
    for (const sharingSwitch of [true, false, undefined]) {
      expect(spendsOwnCredentials(myAccessView(access, { name: 'Alice', email: 'alice@example.com' }), sharingSwitch)).toBe(tenantIsPerson)
    }
  })

  test('no access on the read: only the switch known off says the project is the person\'s own', () => {
    expect(spendsOwnCredentials(null, false)).toBe(true)
    expect(spendsOwnCredentials(null, true)).toBe(false)
    expect(spendsOwnCredentials(undefined, undefined)).toBe(false)
  })
})
