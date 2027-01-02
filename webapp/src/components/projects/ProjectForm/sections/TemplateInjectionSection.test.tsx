/**
 * TemplateInjectionSection: the four settings of the Template Injection skill. Each control
 * writes its own field, a project saved before the fields existed shows the shipped defaults,
 * the provider shows only while callbacks are on, and the command step comes last with a warning.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/TemplateInjectionSection.test.tsx
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, within } from '@testing-library/react'
import { field } from '@/lib/reconSettings/registry'
import { wikiCheckoutPresent } from '@/lib/wikiCheckout.testUtils'
import { TemplateInjectionSection } from './TemplateInjectionSection'

afterEach(cleanup)

const SWITCHES = [
  ['Out-of-band callbacks', 'templateInjectionOobCallbackEnabled'],
  ['Stored template probes', 'templateInjectionStoredProbesEnabled'],
  ['Sandbox escape to command execution', 'templateInjectionExecEnabled'],
] as const

function renderSection(data: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(<TemplateInjectionSection data={data as never} updateField={updateField as never} />)
  return { updateField }
}

const switchNamed = (name: string) => screen.getByRole('switch', { name })
const provider = () => screen.getByRole('textbox', { name: 'OOB provider' }) as HTMLInputElement

describe('TemplateInjectionSection', () => {
  test('a project saved before the fields existed shows the registry defaults', () => {
    renderSection()
    for (const [label, key] of SWITCHES) {
      expect(switchNamed(label).getAttribute('aria-checked'), key).toBe(String(field(key)!.default))
    }
    expect(provider().value).toBe(field('templateInjectionOobProvider')!.default)
  })

  test.each(SWITCHES)('%s shows the saved value and writes %s, both ways', (label, key) => {
    for (const saved of [true, false]) {
      const { updateField } = renderSection({ [key]: saved })
      expect(switchNamed(label).getAttribute('aria-checked')).toBe(String(saved))
      fireEvent.click(switchNamed(label))
      expect(updateField.mock.calls).toEqual([[key, !saved]])
      cleanup()
    }
  })

  test('the provider writes its field, and a cleared one stays empty instead of snapping back', () => {
    const { updateField } = renderSection({ templateInjectionOobProvider: 'oob.example.com' })
    expect(provider().value).toBe('oob.example.com')
    fireEvent.change(provider(), { target: { value: '' } })
    expect(updateField).toHaveBeenCalledWith('templateInjectionOobProvider', '')
    cleanup()
    renderSection({ templateInjectionOobProvider: '' })
    expect(provider().value).toBe('')
  })

  test('the provider shows only while out-of-band callbacks are on', () => {
    renderSection({ templateInjectionOobCallbackEnabled: false, templateInjectionOobProvider: 'oob.example.com' })
    expect(screen.queryByRole('textbox', { name: 'OOB provider' })).toBeNull()
  })

  test('the command step comes last and is the one that carries a warning', () => {
    renderSection()
    const switches = screen.getAllByRole('switch')
    expect(switches.map(s => s.getAttribute('aria-label'))).toEqual(SWITCHES.map(([label]) => label))
    const warning = screen.getByText(/Runs a command on the target\. Turn it on only when the rules of engagement allow it\./)
    expect(within(warning.parentElement!).getByText('Sandbox escape to command execution')).toBeTruthy()
  })

  test('the help link opens the section of the wiki page about this skill', ({ skip }) => {
    renderSection()
    expect(screen.getByRole('link', { name: 'Open Agent Skills wiki page' }).getAttribute('href'))
      .toBe('https://github.com/samugit83/redamon/wiki/Agent-Skills#template-injection')

    const wiki = resolve(process.cwd(), '../redamon.wiki')
    if (!wikiCheckoutPresent(wiki)) skip()
    expect(readFileSync(resolve(wiki, 'Agent-Skills.md'), 'utf8')).toMatch(/^### Template Injection$/m)
  })
})
