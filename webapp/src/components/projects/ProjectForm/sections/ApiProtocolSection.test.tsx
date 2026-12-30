/**
 * ApiProtocolSection: the one switch of the API Protocol Attacks skill. A project saved before the
 * column existed shows it off. "Off" is not "no write at all", so the text says what is still sent, in
 * the registry's words.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/ApiProtocolSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { ApiProtocolSection } from './ApiProtocolSection'

afterEach(cleanup)

const KEY = 'apiProtocolStateChangeEnabled'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<ApiProtocolSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: 'Make real changes on test objects' }) }
}

describe('ApiProtocolSection', () => {
  test('a project saved before the field existed shows the registry default, off', () => {
    const { toggle } = renderSection()
    expect(field(KEY)!.default).toBe(false)
    expect(toggle.getAttribute('aria-checked')).toBe('false')
    expect(screen.getAllByRole('switch')).toHaveLength(1)
  })

  test.each([true, false])('saved as %s: shows it, warns only while it is on, and writes the opposite', saved => {
    const { updateField, text, toggle } = renderSection({ [KEY]: saved })
    expect(toggle.getAttribute('aria-checked')).toBe(String(saved))
    expect(text.includes('A webhook can start builds or messages.')).toBe(saved)
    fireEvent.click(toggle)
    expect(updateField.mock.calls).toEqual([[KEY, !saved]])
  })

  test('it says what is still sent while the switch is off, as the registry does', () => {
    const { text } = renderSection()
    expect(text).toContain(field(KEY)!.meaning!.trim())
    expect(text).toContain('Off: the agent may still run such a function once with the value that is already there.')
    expect(text).toContain('no webhook message that could start a build, a deployment, a payment, an order or an e-mail')
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#api-protocol-attacks')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### API Protocol Attacks$/m)
  })
})
