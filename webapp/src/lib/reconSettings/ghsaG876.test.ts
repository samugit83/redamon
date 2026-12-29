/** GHSA-g876-9pf6-hmwj: no write door stores a scanner option in place of a timing or a port count. */
import { describe, expect, test } from 'vitest'
import { numericBoundsRefusal } from './numericBounds'
import { field } from './registry'
import { validateValue } from './validators'

const UPLOAD = '/app/recon/wordlists/p1/list.txt'

describe('settings that become scanner arguments', () => {
  test.each([
    ['nmapTimingTemplate', `--script=${UPLOAD}`], ['nmapTimingTemplate', `T3 --script=${UPLOAD}`],
    ['nmapTimingTemplate', 'T9'], ['nmapTimingTemplate', ''], ['nmapTimingTemplate', ['T3']],
    ['masscanTopPorts', `--conf=${UPLOAD}`], ['masscanTopPorts', `100\n--conf=${UPLOAD}`],
    ['masscanTopPorts', '65536'], ['masscanTopPorts', '0'], ['masscanTopPorts', '\n'],
    ['naabuTopPorts', '-config'],
  ])('%s refuses %j, in the MCP tools and in the form, create and import', (key, value) => {
    expect(validateValue(key, field(key)!, value)).not.toBeNull()
    expect(numericBoundsRefusal({ [key]: value })?.key).toBe(key)
  })

  test.each([
    ['nmapTimingTemplate', 'T0'], ['nmapTimingTemplate', 'T4'], ['masscanTopPorts', '1000'],
    ['masscanTopPorts', 'full'], ['naabuTopPorts', 'full'], ['naabuTopPorts', '100'],
    ['naabuTopPorts', ''],   // the presets that set their own port list
  ])('%s keeps %j', (key, value) => {
    expect(validateValue(key, field(key)!, value)).toBeNull()
    expect(numericBoundsRefusal({ [key]: value })).toBeNull()
  })

  test('a value stored before the check does not block an unrelated save', () => {
    expect(numericBoundsRefusal({ nmapTimingTemplate: '4' }, key => key === 'nmapTimingTemplate')).toBeNull()
  })
})
