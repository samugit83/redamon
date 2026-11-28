/**
 * The stored code-location shape (agentic/code_intel/locations.py STORED) read back, and the
 * evidence basis in words. A string that is not the stored shape is shown as it is.
 *
 * Run: npx vitest run src/lib/codeLocations.test.ts --no-file-parallelism
 */
import { describe, test, expect } from 'vitest'
import {
  codeLocationList, codeLocationsLine, codePlace, codeRoleText, evidenceBasisText, parseCodeLocation, readEvidenceBasis,
} from './codeLocations'

describe('parseCodeLocation', () => {
  test('reads path, lines, role and symbol', () => {
    expect(parseCodeLocation('src/app server.py:18-21 (sink run_query)')).toEqual({
      raw: 'src/app server.py:18-21 (sink run_query)', path: 'src/app server.py', start: 18, end: 21, role: 'sink', symbol: 'run_query',
    })
    expect(parseCodeLocation('app.py:7')).toMatchObject({ path: 'app.py', start: 7, end: null, role: null, symbol: null })
    expect(parseCodeLocation('lib/db.py:40 (missing_check)')).toMatchObject({ role: 'missing_check', symbol: null })
  })

  test('another shape is kept as text, never guessed', () => {
    const odd = parseCodeLocation('somewhere in app.py')
    expect(odd).toMatchObject({ path: 'somewhere in app.py', start: null })
    expect(codePlace(odd)).toBe('somewhere in app.py')
  })

  test('place and role in words', () => {
    expect(codePlace(parseCodeLocation('a.py:3-9 (root_cause f)'))).toBe('a.py:3-9')
    expect(codeRoleText('missing_check')).toBe('missing check')
    expect(codeRoleText(null)).toBe('')
  })
})

describe('lists and basis', () => {
  test('strings only, each once, in order', () => {
    expect(codeLocationList(['a.py:1', 3, '', 'a.py:1', 'b.py:2'])).toEqual(['a.py:1', 'b.py:2'])
    expect(codeLocationList('a.py:1')).toEqual([])
  })

  test('one line, capped', () => {
    expect(codeLocationsLine(['a.py:1', 'b.py:2'])).toBe('a.py:1; b.py:2')
    expect(codeLocationsLine(['a.py:1', 'b.py:2', 'c.py:3'], 2)).toBe('a.py:1; b.py:2; and 1 more')
  })

  test('the basis is one of three, else unknown', () => {
    expect(readEvidenceBasis('both')).toBe('both')
    expect(readEvidenceBasis('BOTH')).toBeNull()
    expect(evidenceBasisText('code')).toMatch(/never tested live/)
    expect(evidenceBasisText(null)).toBe('')
  })
})
