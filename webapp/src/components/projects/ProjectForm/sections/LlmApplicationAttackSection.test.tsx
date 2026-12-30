/**
 * LlmApplicationAttackSection: the one switch of the AI Feature Attacks skill. A project saved
 * before the column existed shows it off, and the warning about other users stands only while it is on.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/LlmApplicationAttackSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { LlmApplicationAttackSection } from './LlmApplicationAttackSection'

afterEach(cleanup)

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(<LlmApplicationAttackSection data={data as never} updateField={updateField as never} />)
  return { updateField, toggle: screen.getByRole('switch', { name: 'Let the assistant act and learn' }) }
}

describe('LlmApplicationAttackSection', () => {
  test('a project saved before the field existed shows the registry default, off', () => {
    const { toggle } = renderSection()
    expect(field('llmAttackStateChangeEnabled')!.default).toBe(false)
    expect(toggle.getAttribute('aria-checked')).toBe('false')
  })

  test.each([true, false])('saved as %s: shows it, warns only while it is on, and writes the opposite', saved => {
    const { updateField, toggle } = renderSection({ llmAttackStateChangeEnabled: saved })
    expect(toggle.getAttribute('aria-checked')).toBe(String(saved))
    expect(screen.queryAllByText(/can reach other users until it is taken back\. Use a test system/)).toHaveLength(saved ? 1 : 0)
    fireEvent.click(toggle)
    expect(updateField.mock.calls).toEqual([['llmAttackStateChangeEnabled', !saved]])
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#ai-feature-attacks')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### AI Feature Attacks$/m)
  })
})
