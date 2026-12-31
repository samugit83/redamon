/**
 * PathTraversalSection: the switch that lets the agent prove a file delete. A project saved before the
 * column existed shows it off, and the text says before somebody turns it on what can be lost.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/PathTraversalSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { PathTraversalSection } from './PathTraversalSection'

afterEach(cleanup)

const KEY = 'pathTraversalFileDeleteEnabled'
const LABEL = 'Prove arbitrary file delete'
const ZIP_SLIP = 'Archive extraction (Zip Slip) write tests'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<PathTraversalSection data={data as never} updateField={updateField as never} />)
  const checked = (name: string) => screen.getByRole('switch', { name }).getAttribute('aria-checked')
  return { updateField, checked, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: LABEL }) }
}

describe('PathTraversalSection: prove a file delete', () => {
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

  test('it is not the switch for Zip Slip', () => {
    const { checked } = renderSection({ pathTraversalArchiveExtractionEnabled: true, [KEY]: false })
    expect([checked(ZIP_SLIP), checked(LABEL)]).toEqual(['true', 'false'])
  })

  test('it says that the file is gone for good, that off sends nothing, and when it does not count', () => {
    const { text } = renderSection()
    for (const said of [
      'That file cannot be brought back, and a badly built function can take files of others with it. In a folder shared with others the agent asks first.',
      'Off: nothing is sent to a function that deletes, clears, moves or renames a file.',
      'Not used in stealth mode or when the engagement forbids exploitation.',
    ]) expect(text).toContain(said)
    expect(field(KEY)).toMatchObject({ roe_parse: 'tighten_only', roe_safe_value: false, share: 'gate' })
  })
})
