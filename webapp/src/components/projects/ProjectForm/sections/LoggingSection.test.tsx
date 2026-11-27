/**
 * The Logging section (LOGS_MANAGEMENT §8.3): one row per log group with a switch, a level select
 * over the registry's closed set and a retention within the registry's bounds, plus the agent's
 * per-chat log size and copies.
 *
 * Fallbacks in the style of clearedFallbacks.test.ts: a project saved before the columns existed
 * shows the registry defaults, and every write that cannot read its input writes the registry
 * default, never a literal of its own. Debug carries its note. A person who cannot write the
 * project changes nothing.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/sections/LoggingSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, within } from '@testing-library/react'
import { field, fieldsWhere } from '@/lib/reconSettings/registry'
import { RegistryFieldsReadOnly } from '../RegistryFields'
import { numericDefault } from '../formDefaults'
import { DEBUG_NOTE, LoggingSection, levelOf, retentionOf } from './LoggingSection'

afterEach(cleanup)

const LOGGING = fieldsWhere(f => f.group === 'logging')
const SWITCHES = LOGGING.filter(f => f.type === 'boolean').map(f => f.key)
const LEVELS = LOGGING.filter(f => f.values).map(f => f.key)
const RETENTIONS = LOGGING.filter(f => f.type === 'int').map(f => f.key)

function renderSection(data: Record<string, unknown> = {}, opts: { readOnly?: boolean; context?: boolean } = {}) {
  const updateField = vi.fn()
  const section = <LoggingSection data={data as never} updateField={updateField as never} readOnly={opts.readOnly} />
  render(opts.context ? <RegistryFieldsReadOnly.Provider value>{section}</RegistryFieldsReadOnly.Provider> : section)
  return { updateField }
}

const levelSelect = (key: string) => document.getElementById(`logging-${key}`) as HTMLSelectElement
const retentionInput = (key: string) => document.getElementById(`logging-${key}`) as HTMLInputElement
const writesOf = (updateField: ReturnType<typeof vi.fn>, key: string) =>
  updateField.mock.calls.filter(([k]) => k === key).map(([, v]) => v)

describe('one row per log group', () => {
  test('ten rows, each a switch, a level select and a retention input, over exactly the logging columns', () => {
    renderSection()
    expect([SWITCHES.length, LEVELS.length, RETENTIONS.length]).toEqual([10, 10, 10])
    const rows = screen.getAllByRole('group', { name: / logs$/ })
    expect(rows).toHaveLength(10)
    for (const row of rows) {
      expect(within(row).getAllByRole('switch')).toHaveLength(1)
      expect(within(row).getAllByRole('combobox')).toHaveLength(1)
      expect(within(row).getAllByRole('spinbutton')).toHaveLength(1)
    }
    for (const key of LEVELS) expect(levelSelect(key), key).not.toBeNull()
    for (const key of RETENTIONS) expect(retentionInput(key), key).not.toBeNull()
  })

  test('the level select offers exactly the registry values, in order', () => {
    renderSection()
    for (const key of LEVELS) {
      const options = [...levelSelect(key).options].map(o => o.value)
      expect(options, key).toEqual(field(key)!.values)
      expect(options, key).toEqual(['normal', 'verbose', 'debug'])
    }
  })

  test('the retention input carries the registry bounds', () => {
    renderSection()
    for (const key of RETENTIONS) {
      const input = retentionInput(key)
      expect([key, input.min, input.max]).toEqual([key, String(field(key)!.bounds!.min), String(field(key)!.bounds!.max)])
    }
  })
})

describe('the fallbacks are the registry defaults', () => {
  test('a project saved before the columns existed shows every group on, Normal, kept 30 days', () => {
    renderSection()
    for (const s of screen.getAllByRole('switch')) expect(s).toHaveAttribute('aria-checked', 'true')
    for (const key of LEVELS) expect(levelSelect(key).value, key).toBe(field(key)!.default)
    for (const key of RETENTIONS) expect(Number(retentionInput(key).value), key).toBe(numericDefault(key as never))
    for (const key of SWITCHES) expect(field(key)!.default, key).toBe(true)
    for (const key of LEVELS) expect(field(key)!.default, key).toBe('normal')
    for (const key of RETENTIONS) expect(field(key)!.default, key).toBe(30)
  })

  test('a stored level outside the set reads as the default', () => {
    renderSection({ logReconLevel: 'TRACE', logAgentLevel: 'debug' })
    expect(levelSelect('logReconLevel').value).toBe('normal')
    expect(levelSelect('logAgentLevel').value).toBe('debug')
    expect(levelOf('logReconLevel', 'trace')).toBe('normal')
    expect(levelOf('logReconLevel', undefined)).toBe('normal')
    expect(levelOf('logReconLevel', 'verbose')).toBe('verbose')
  })

  test('a level the select cannot hold writes the default', () => {
    const { updateField } = renderSection({ logGvmLevel: 'debug' })
    fireEvent.change(levelSelect('logGvmLevel'), { target: { value: 'verbose' } })
    fireEvent.change(levelSelect('logGvmLevel'), { target: { value: 'trace' } })
    expect(writesOf(updateField, 'logGvmLevel')).toEqual(['verbose', 'normal'])
  })

  test('a cleared retention box keeps its draft while typing and saves the default on blur', () => {
    const { updateField } = renderSection({ logTriageRetentionDays: 7 })
    const input = retentionInput('logTriageRetentionDays')
    fireEvent.change(input, { target: { value: '' } })
    expect(writesOf(updateField, 'logTriageRetentionDays')).toEqual([])
    fireEvent.blur(input)
    expect(writesOf(updateField, 'logTriageRetentionDays')).toEqual([numericDefault('logTriageRetentionDays')])
  })

  test('a typed retention is written as whole days within the bounds; 0 is kept, it means forever', () => {
    const { updateField } = renderSection({ logCodefixRetentionDays: 30 })
    const input = retentionInput('logCodefixRetentionDays')
    for (const typed of ['0', '7', '5000', '-3', '30']) {
      fireEvent.change(input, { target: { value: typed } })
      fireEvent.blur(input)
    }
    // The last is the value already there: nothing to write.
    expect(writesOf(updateField, 'logCodefixRetentionDays')).toEqual([0, 7, 3650, 0])
    expect(retentionOf('logCodefixRetentionDays', 'abc')).toBeNull()
    expect(retentionOf('logCodefixRetentionDays', '12.9')).toBe(12)
  })

  test('a retention is written when the box is left or Enter is pressed, never per keystroke', () => {
    const { updateField } = renderSection({ logReconRetentionDays: 30 })
    const input = retentionInput('logReconRetentionDays')
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: '9' } })
    fireEvent.change(input, { target: { value: '90' } })
    expect(updateField).not.toHaveBeenCalled()
    expect(input.value).toBe('90')
    fireEvent.blur(input)
    expect(updateField.mock.calls).toEqual([['logReconRetentionDays', 90]])

    fireEvent.change(input, { target: { value: '1' } })
    fireEvent.change(input, { target: { value: '14' } })
    expect(updateField).toHaveBeenCalledTimes(1)
    // Enter writes the box and does not submit the form around it.
    expect(fireEvent.keyDown(input, { key: 'Enter' })).toBe(false)
    expect(updateField.mock.calls[1]).toEqual(['logReconRetentionDays', 14])
    expect(fireEvent.keyDown(input, { key: 'a' })).toBe(true)
  })

  test('the switch writes a boolean to its own column', () => {
    const { updateField } = renderSection({ logSupplyChainEnabled: true })
    fireEvent.click(screen.getByRole('switch', { name: 'Save the Supply chain logs' }))
    expect(updateField.mock.calls).toEqual([['logSupplyChainEnabled', false]])
  })

  test('the agent log size and copies: a cleared box saves the registry default, a typed 0 copies is kept', () => {
    const { updateField } = renderSection({ agentLogMaxMb: 50, agentLogBackupCount: 3 })
    const size = screen.getByLabelText('Agent log size (MB)')
    const copies = screen.getByLabelText('Agent log copies')
    fireEvent.change(size, { target: { value: '' } })
    fireEvent.change(size, { target: { value: '2000' } })
    fireEvent.change(copies, { target: { value: '' } })
    fireEvent.change(copies, { target: { value: '0' } })
    expect(writesOf(updateField, 'agentLogMaxMb')).toEqual([numericDefault('agentLogMaxMb'), 1024])
    expect(writesOf(updateField, 'agentLogBackupCount')).toEqual([numericDefault('agentLogBackupCount'), 0])
    expect([numericDefault('agentLogMaxMb'), numericDefault('agentLogBackupCount')]).toEqual([10, 5])
    expect([field('agentLogMaxMb')!.form_section, field('agentLogBackupCount')!.form_section]).toEqual(['LoggingSection', 'LoggingSection'])
  })
})

describe('the Debug note', () => {
  test('shown on a group at Debug, and only there', () => {
    renderSection({ logAgentLevel: 'debug', logReconLevel: 'verbose' })
    const notes = screen.getAllByRole('note')
    expect(notes).toHaveLength(1)
    expect(notes[0]).toHaveTextContent(DEBUG_NOTE)
    expect(DEBUG_NOTE).toBe('raw tool output and model prompts; redaction catches known secret shapes only')
    expect(within(screen.getByRole('group', { name: 'Agent chat logs' })).getByRole('note')).toBe(notes[0])
  })

  test('each level shows what it adds; Debug shows what Verbose adds too', () => {
    renderSection({ logGvmLevel: 'verbose' })
    const gvm = screen.getByRole('group', { name: 'GVM logs' })
    expect(within(gvm).getByText("Adds the scanner's DEBUG lines.")).toBeInTheDocument()
    cleanup()
    renderSection({ logGvmLevel: 'debug' })
    expect(screen.getByRole('group', { name: 'GVM logs' })).toHaveTextContent(/DEBUG lines\. Adds python-gvm's DEBUG lines/)
  })

  test('no note at the default level', () => {
    renderSection()
    expect(screen.queryAllByRole('note')).toEqual([])
  })
})

describe('read-only', () => {
  for (const [name, opts] of [['the readOnly prop', { readOnly: true }], ['the read-only form', { context: true }]] as const) {
    test(`${name}: every control is disabled and nothing is written`, () => {
      const { updateField } = renderSection({ logReconLevel: 'debug' }, opts)
      for (const el of [...screen.getAllByRole('switch'), ...screen.getAllByRole('combobox'), ...screen.getAllByRole('spinbutton')]) {
        expect(el).toBeDisabled()
      }
      fireEvent.click(screen.getByRole('switch', { name: 'Save the Full recon logs' }))
      expect(updateField).not.toHaveBeenCalled()
      // What Debug saves is still said to a reader.
      expect(screen.getByRole('note')).toHaveTextContent(DEBUG_NOTE)
    })
  }
})
