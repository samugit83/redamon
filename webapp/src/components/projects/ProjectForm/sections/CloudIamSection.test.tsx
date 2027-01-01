/**
 * CloudIamSection: the one switch of the Cloud IAM skill. A project saved before the column existed shows it
 * off, and the text says what the switch does before somebody turns it on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/CloudIamSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { CloudIamSection } from './CloudIamSection'

afterEach(cleanup)

const KEY = 'cloudIamMutationEnabled'
const WARNING = 'Tell the owner of the cloud account before you use this.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<CloudIamSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: 'Create one test object in the cloud account' }) }
}

describe('CloudIamSection', () => {
  test('a project saved before the field existed shows the registry default, off', () => {
    const { toggle } = renderSection()
    expect(field(KEY)!.default).toBe(false)
    expect(toggle.getAttribute('aria-checked')).toBe('false')
    expect(screen.getAllByRole('switch')).toHaveLength(1)
  })

  test.each([true, false])('saved as %s: shows it, warns only while it is on, and writes the opposite', saved => {
    const { updateField, text, toggle } = renderSection({ [KEY]: saved })
    expect(toggle.getAttribute('aria-checked')).toBe(String(saved))
    expect(text.includes(WARNING)).toBe(saved)
    fireEvent.click(toggle)
    expect(updateField.mock.calls).toEqual([[KEY, !saved]])
  })

  test('it says what the switch does before it is on', () => {
    const { text } = renderSection()
    for (const said of [
      'Let the agent create one harmless object of its own in the cloud account you name, read it back and delete it, to show that changes really get through: a policy attached to nothing (AWS), a disabled custom role without rights (Google), a role definition assigned to nobody (Azure).',
      'It never gives an identity more rights, never makes a key or a login, never passes a role.',
      'Google keeps the name of the deleted role for up to 44 days, and the log of the owner shows both steps.',
      'If the object cannot be deleted, the agent stops and tells you its name.',
      'Off: the agent only reads and simulates.',
      'Not used in stealth mode or when the engagement forbids exploitation.',
    ]) expect(text).toContain(said)
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#cloud-iam')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### Cloud IAM$/m)
  })
})
