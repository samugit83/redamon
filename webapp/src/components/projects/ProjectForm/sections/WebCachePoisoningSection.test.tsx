/**
 * WebCachePoisoningSection: the one switch of the Web Cache Poisoning skill. A project saved before the
 * column existed shows it off. Real visitors may see a test value in one rare case, so the text says so
 * before somebody turns it on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/WebCachePoisoningSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { WebCachePoisoningSection } from './WebCachePoisoningSection'

afterEach(cleanup)

const KEY = 'webCacheInputTestsEnabled'
const WARNING = 'Tell the owner of the site before you use this on a live system.'

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  const { container } = render(<WebCachePoisoningSection data={data as never} updateField={updateField as never} />)
  return { updateField, text: container.textContent!.replace(/\s+/g, ' '), toggle: screen.getByRole('switch', { name: 'Send test values to caches' }) }
}

describe('WebCachePoisoningSection', () => {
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

  test('it says before the switch is on that visitors may see a value in one rare case', () => {
    const { text } = renderSection()
    for (const said of [
      'One rare case cannot be excluded: a menu or footer that the site keeps once for all pages may hold a test value for a short time, and real visitors would see it.',
      'Off: the agent only looks and names suspicions.',
      'Not used in stealth mode or when the engagement forbids exploitation.',
    ]) expect(text).toContain(said)
    expect(field(KEY)!.meaning).toContain('real visitors would see it')
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#web-cache-poisoning')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### Web Cache Poisoning$/m)
  })
})
