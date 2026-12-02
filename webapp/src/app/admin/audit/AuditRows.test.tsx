/**
 * The audit rows format their dates through one shared Intl formatter (ADM-5): each row wrote
 * its time twice (the cell and the Details button's label) with `toLocaleString(undefined,
 * options)`, which builds a new formatter per call.
 *
 * Run: npx vitest run src/app/admin/audit/AuditRows.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import type { AuditLogEntry, AuditPerson } from '@/lib/authz/auditReader'

vi.mock('next/link', () => ({ default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a> }))

/** Counts `new Intl.DateTimeFormat(...)`, building the real one each time. */
function spyOnDateTimeFormat() {
  const Real = Intl.DateTimeFormat
  return vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (...args: ConstructorParameters<typeof Real>) {
    return new Real(...args)
  } as unknown as typeof Real)
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.resetModules()
})

const person = (i: number): AuditPerson => ({
  id: `u${i}`, name: `User ${i}`, email: `user${i}@example.com`, accountType: null, deleted: false,
})

function entries(count: number): AuditLogEntry[] {
  return Array.from({ length: count }, (_, i) => ({
    kind: 'audit', id: `a${i}`, at: new Date(Date.UTC(2026, 10, 13, 11, 0, i)).toISOString(),
    action: 'user.update', label: 'Changed an account', group: 'accounts', actor: person(i), onBehalfOf: null,
    target: { type: 'user', id: `u${i}`, account: null }, project: null, permission: null, source: 'webapp',
  }))
}

describe('the audit rows', () => {
  test('build one date formatter for every cell and every Details label', async () => {
    // A fresh module graph, so the shared formatter is built inside this render.
    const { AuditRows } = await import('./AuditRows')
    const ctor = spyOnDateTimeFormat()
    const rows = entries(200)
    render(<AuditRows table="audit" entries={rows} onOpen={() => {}} />)

    expect(screen.getAllByRole('row')).toHaveLength(201)
    expect(ctor).toHaveBeenCalledTimes(1)
    const first = new Date(rows[0].at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
    expect(screen.getAllByText(first)[0].tagName).toBe('TIME')
    expect(screen.getByRole('button', { name: `Details: Changed an account, ${first}` })).toBeTruthy()
  })
})
