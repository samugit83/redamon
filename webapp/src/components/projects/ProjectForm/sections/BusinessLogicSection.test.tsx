/**
 * BusinessLogicSection: the one switch of the Business Logic skill. It is off on a project saved before
 * the field existed, writes its own field, and warns about what it leaves behind while it is on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/BusinessLogicSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { BusinessLogicSection } from './BusinessLogicSection'

afterEach(cleanup)

const KEY = 'businessLogicStateChangeEnabled'
const WARNING = 'The agent will create orders and refunds on the target. Use a shop in test mode, name one test item, and be ready to reverse what is left.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<BusinessLogicSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' ') }
}

const theSwitch = () => screen.getByRole('switch', { name: 'Complete value-changing actions' })

describe('BusinessLogicSection', () => {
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

  test('it says what stays off without it, and warns only while it is on', () => {
    const off = renderSection()
    expect(off.text).toContain('Not used in stealth mode or when the engagement forbids exploitation.')
    expect(off.text).not.toContain(WARNING)
    cleanup()
    expect(renderSection({ [KEY]: true }).text).toContain(WARNING)
  })
})
