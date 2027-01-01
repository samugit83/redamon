/**
 * CrossOriginAttacksSection: the one switch of the Cross-Origin Attacks skill. A project saved before the column existed shows it
 * off, and the text says what the switch does before somebody turns it on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/CrossOriginAttacksSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { CrossOriginAttacksSection } from './CrossOriginAttacksSection'

afterEach(cleanup)

const KEY = 'crossOriginStateChangeEnabled'
const WARNING = 'Use test accounts only. If a run is cut off, look at the value it changed.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<CrossOriginAttacksSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: 'Changes sent from another site' }) }
}

describe('CrossOriginAttacksSection', () => {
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
      'Let the agent prove a forged request: a page of another site, which exists only in the browser of the agent, changes one harmless text value of your second test account (a nickname, a note), and the agent puts the old value back with the form of the page.',
      'It needs two test accounts of yours.',
      'Payments, orders, deletions, messages, e-mail addresses and passwords are never touched.',
      'Off: the agent stops the form inside its browser and names a suspicion.',
      'Not used in stealth mode or when the engagement forbids exploitation.',
    ]) expect(text).toContain(said)
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#cross-origin-attacks')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### Cross\-Origin Attacks$/m)
  })
})
