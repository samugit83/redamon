/**
 * DosSection: the switch that lets the agent send a form up to five times. A project saved before the
 * column existed shows it off, and the text says how many, to whom, and that the Rules of Engagement decide.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/DosSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { DosSection } from './DosSection'

afterEach(cleanup)

const KEY = 'dosMessageAmplificationEnabled'
const LABEL = 'Test email/SMS amplification'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<DosSection data={data as never} updateField={updateField as never} />)
  const checked = (name: string) => screen.getByRole('switch', { name }).getAttribute('aria-checked')
  return { updateField, checked, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: LABEL }) }
}

describe('DosSection: test email/SMS amplification', () => {
  test('a project saved before the field existed shows the registry default, off', () => {
    const { checked } = renderSection()
    expect(field(KEY)!.default).toBe(false)
    expect(checked(LABEL)).toBe('false')
  })

  test.each([true, false])('saved as %s: shows it and writes the opposite, nothing else', saved => {
    const { updateField, checked, toggle } = renderSection({ [KEY]: saved })
    expect(checked(LABEL)).toBe(String(saved))
    fireEvent.click(toggle)
    expect(updateField.mock.calls).toEqual([[KEY, !saved]])
  })

  test('it is not the switch for Assessment Only', () => {
    const { checked } = renderSection({ dosAssessmentOnly: true, [KEY]: false })
    expect([checked('Assessment Only'), checked(LABEL)]).toEqual(['true', 'false'])
  })

  test('it says how many, to whom, and what else must allow it', () => {
    const { text } = renderSection()
    for (const said of [
      'Send at most five requests in a run, all forms together, only to your own address, to see whether a limit is missing.',
      'The first goes alone: if it brings several messages, it is the last. SMS only after your yes in the chat.',
      'Works only when the Rules of Engagement allow DoS testing.',
    ]) expect(text).toContain(said)
    expect(field(KEY)).toMatchObject({ roe_parse: 'tighten_only', roe_safe_value: false, share: 'gate' })
  })

  test('Assessment Only promises no attack scripts', () => {
    const { text } = renderSection()
    expect(text).toContain('(versions, known CVEs, small measurements) without an attack.')
    expect(text).not.toContain('nmap scripts')
  })
})
