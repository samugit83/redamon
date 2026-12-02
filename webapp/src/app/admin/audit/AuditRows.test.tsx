/**
 * The audit rows format their dates through one shared Intl formatter (ADM-5): each row wrote
 * its time twice (the cell and the Details button's label) with `toLocaleString(undefined,
 * options)`, which builds a new formatter per call.
 *
 * Run: npx vitest run src/app/admin/audit/AuditRows.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { useState } from 'react'
import type { AuditEntryView, AuditLogEntry, AuditPerson } from '@/lib/authz/auditReader'

const labels = vi.hoisted(() => ({ renders: 0 }))
vi.mock('@/components/auth/IdentityLabel', () => ({
  IdentityLabel: ({ email }: { email: string }) => {
    labels.renders++
    return <span>{email}</span>
  },
}))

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
  labels.renders = 0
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

describe('typing an audit filter', () => {
  test('leaves the loaded rows as they are; new rows render them again', async () => {
    const { AuditRows } = await import('./AuditRows')
    const loaded = entries(150)

    // As the audit page does: the filter draft is page state, and the loaded pages are flattened
    // into a new array on every render.
    function Page({ pages }: { pages: AuditLogEntry[][] }) {
      const [draft, setDraft] = useState('')
      const [, setSelected] = useState<AuditEntryView | null>(null)
      return (
        <>
          <input aria-label="Actor" value={draft} onChange={(e) => setDraft(e.target.value)} />
          <AuditRows table="audit" entries={pages.flat()} onOpen={setSelected} />
        </>
      )
    }
    const { rerender } = render(<Page pages={[loaded.slice(0, 100), loaded.slice(100)]} />)
    expect(labels.renders).toBe(150)

    for (const text of ['u', 'us', 'use', 'user1@example.com']) fireEvent.change(screen.getByLabelText('Actor'), { target: { value: text } })
    expect(labels.renders).toBe(150)

    // "Load more": a third page arrives.
    rerender(<Page pages={[loaded.slice(0, 100), loaded.slice(100), entries(160).slice(150)]} />)
    expect(screen.getAllByRole('row')).toHaveLength(161)
    expect(labels.renders).toBeGreaterThan(150)
  })
})
