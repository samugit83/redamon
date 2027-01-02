/**
 * ParserDifferentialSection: the one switch of the Parser Differentials skill. A project saved before the column existed shows it
 * off, and the text says what the switch does before somebody turns it on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/ParserDifferentialSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { ParserDifferentialSection } from './ParserDifferentialSection'

afterEach(cleanup)

const KEY = 'parserDifferentialStateChangeEnabled'
const WARNING = 'Two new accounts can stay in the application until you delete them. Give the agent addresses of your own.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<ParserDifferentialSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: 'Create test accounts' }) }
}

describe('ParserDifferentialSection', () => {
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
      'Let the agent sign up at most two accounts with the addresses you give it, one of them with the same name in other letters, to show that two names open one account.',
      'It signs in with both, changes nothing in them, and lists them at the end for you to delete.',
      'Off: it only compares how pages read a name.',
      'In stealth mode, or when the engagement forbids exploitation, it does none of this.',
    ]) expect(text).toContain(said)
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#parser-differentials')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### Parser Differentials$/m)
  })
})
