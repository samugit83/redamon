/**
 * FederatedIdentitySection: the one switch of the OAuth / OIDC / SAML skill. It is off on a project
 * saved before the field existed, writes its own field, and says what it leaves behind.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/FederatedIdentitySection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { FederatedIdentitySection } from './FederatedIdentitySection'

afterEach(cleanup)

const KEY = 'federatedIdentityAccountChangesEnabled'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(<FederatedIdentitySection data={data as never} updateField={updateField as never} />)
  return { updateField }
}

const theSwitch = () => screen.getByRole('switch', { name: 'Create or link test accounts' })

describe('FederatedIdentitySection', () => {
  test('a project saved before the field existed shows the registry default, which is off', () => {
    renderSection()
    expect(field(KEY)!.default).toBe(false)
    expect(theSwitch().getAttribute('aria-checked')).toBe('false')
    expect(screen.getAllByRole('switch')).toHaveLength(1)
  })

  test('it shows the saved value and writes its own field, both ways', () => {
    for (const saved of [true, false]) {
      const { updateField } = renderSection({ [KEY]: saved })
      expect(theSwitch().getAttribute('aria-checked')).toBe(String(saved))
      fireEvent.click(theSwitch())
      expect(updateField.mock.calls).toEqual([[KEY, !saved]])
      cleanup()
    }
  })

  test('the text is the registry\'s, with the accounts it leaves behind', () => {
    const { container } = render(<FederatedIdentitySection data={{} as never} updateField={vi.fn() as never} />)
    const text = container.textContent!.replace(/\s+/g, ' ')
    expect(text).toContain(field(KEY)!.meaning!.trim())
    expect(text).toContain('It leaves accounts behind that you must delete.')
  })
})
