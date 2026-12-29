/**
 * A column the registry does not describe is withheld as a secret: a Core plugin that was removed
 * with its data kept leaves its columns filled, and its registry left with it.
 *
 * @vitest-environment node
 */
import { describe, expect, test, vi } from 'vitest'

vi.mock('@/lib/projectColumns', () => ({
  PROJECT_SCALAR_COLUMNS: new Set(['id', 'name', 'targetDomain', 'examplePluginToken']),
}))

import { SCAN_UNREAD_SECRET_FIELDS, SHARE_SECRET_FIELDS, holdsShareSecret, projectReadView, scanReadView } from './projectReadView'

const FAKE = 'rbac-fake-share-secret-0002'
const row = { id: 'p1', name: 'P', targetDomain: 'example.com', scopeGroups: [], examplePluginToken: FAKE }

describe('a column no registry describes', () => {
  test('reaches the owner', () => {
    expect(projectReadView(row, { level: 'owner' })).toEqual(row)
  })

  test.each([[{ level: 'read' }], [{ level: 'write' }], [null], [undefined]])('is withheld from %o', (access) => {
    const { examplePluginToken: _withheld, ...rest } = row
    expect(projectReadView(row, access)).toEqual(rest)
  })

  test('is withheld from a scan container, and the answer that holds it is never cached', () => {
    expect(scanReadView(row)).not.toHaveProperty('examplePluginToken')
    expect(holdsShareSecret(row)).toBe(true)
  })

  test('a described column and a relation are not taken for one', () => {
    for (const name of ['id', 'name', 'targetDomain', 'scopeGroups']) {
      expect(SHARE_SECRET_FIELDS).not.toContain(name)
      expect(SCAN_UNREAD_SECRET_FIELDS).not.toContain(name)
    }
  })
})
