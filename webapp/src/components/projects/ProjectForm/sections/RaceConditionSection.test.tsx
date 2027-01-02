/**
 * RaceConditionSection: the one switch of the Race Conditions skill. It is off on a project saved before
 * the field existed, writes its own field, and warns about what it leaves behind while it is on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/RaceConditionSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { RaceConditionSection } from './RaceConditionSection'

afterEach(cleanup)

const KEY = 'raceConditionStateChangeEnabled'
const WARNING = 'A won race leaves wrong orders or balances on the target. Use a system in test mode and be ready to correct them.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<RaceConditionSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' ') }
}

const theSwitch = () => screen.getByRole('switch', { name: 'Race orders, payments and balances' })

describe('RaceConditionSection', () => {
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
