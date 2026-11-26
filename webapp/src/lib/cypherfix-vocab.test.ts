/**
 * One remediation vocabulary for triage and the webapp (CypherFix bug 1).
 *
 * Triage writes `dependency_upgrade`, `manual_review` and `trivial`; the webapp
 * used to know `dependency_update`, `secret_rotation` and `critical` instead, so
 * every package item showed a raw type, the Code icon, and "requires manual
 * intervention" in place of Start CodeFix. The Python side of the parity is
 * agentic/tests/test_cypherfix_vocab_parity.py.
 *
 * Run: npx vitest run src/lib/cypherfix-vocab.test.ts
 */
import { describe, test, expect } from 'vitest'
import vocab from './cypherfix-vocab.json'
import {
  CODEFIX_TYPES,
  FIX_COMPLEXITIES,
  FIX_COMPLEXITY_LABELS,
  REMEDIATION_TYPES,
  REMEDIATION_TYPE_LABELS,
  codefixSupported,
  fixComplexityLabel,
  fixComplexityOf,
  remediationTypeLabel,
  remediationTypeOf,
} from './cypherfix-types'
import {
  OTHER_TYPE_ICON,
  TYPE_ICONS,
} from '@/app/graph/components/CypherFixTab/RemediationDashboard/RemediationTypeIcon'

describe('every remediation type is fully described', () => {
  test('the types are the ones triage writes, in its order', () => {
    expect(REMEDIATION_TYPES).toEqual([
      'code_fix', 'config_change', 'dependency_upgrade', 'infrastructure', 'manual_review',
    ])
    expect(FIX_COMPLEXITIES).toEqual(['trivial', 'low', 'medium', 'high'])
  })

  test.each(REMEDIATION_TYPES)('%s has a label, an icon and a CodeFix decision', (type) => {
    expect(REMEDIATION_TYPE_LABELS[type]).toMatch(/\S/)
    expect(remediationTypeLabel(type)).toBe(REMEDIATION_TYPE_LABELS[type])
    expect(TYPE_ICONS[type]).toBeTruthy()
    expect(TYPE_ICONS[type]).not.toBe(OTHER_TYPE_ICON)
    expect(typeof vocab.remediationTypes[type].codefix).toBe('boolean')
    expect(codefixSupported(type)).toBe(vocab.remediationTypes[type].codefix)
  })

  test('no icon is kept for a type the vocabulary dropped', () => {
    expect(Object.keys(TYPE_ICONS).sort()).toEqual([...REMEDIATION_TYPES].sort())
  })

  test.each(FIX_COMPLEXITIES)('complexity %s has a label', (level) => {
    expect(FIX_COMPLEXITY_LABELS[level]).toMatch(/\S/)
    expect(fixComplexityLabel(level)).toBe(FIX_COMPLEXITY_LABELS[level])
  })

  test('CodeFix takes code, dependency and config items, and only those', () => {
    expect([...CODEFIX_TYPES].sort()).toEqual(['code_fix', 'config_change', 'dependency_upgrade'])
    expect(codefixSupported('infrastructure')).toBe(false)
    expect(codefixSupported('manual_review')).toBe(false)
  })
})

describe('rows the old LLM triage wrote still read', () => {
  test('dependency_update reads as dependency_upgrade, and keeps Start CodeFix', () => {
    expect(remediationTypeOf('dependency_update')).toBe('dependency_upgrade')
    expect(remediationTypeLabel('dependency_update')).toBe('Dependency Upgrade')
    expect(codefixSupported('dependency_update')).toBe(true)
  })

  test('secret_rotation reads as manual_review', () => {
    expect(remediationTypeOf('secret_rotation')).toBe('manual_review')
    expect(codefixSupported('secret_rotation')).toBe(false)
  })

  test('critical complexity reads as high', () => {
    expect(fixComplexityOf('critical')).toBe('high')
    expect(fixComplexityLabel('critical')).toBe('High')
  })

  test('every alias lands on a current name and none shadows one', () => {
    for (const [legacy, current] of Object.entries(vocab.legacyAliases.remediationType)) {
      expect(REMEDIATION_TYPES).toContain(current)
      expect(REMEDIATION_TYPES).not.toContain(legacy)
    }
    for (const [legacy, current] of Object.entries(vocab.legacyAliases.fixComplexity)) {
      expect(FIX_COMPLEXITIES).toContain(current)
      expect(FIX_COMPLEXITIES).not.toContain(legacy)
    }
  })

  test('case, spaces and hyphens normalise the way remediation.py does', () => {
    expect(remediationTypeOf(' Dependency-Upgrade ')).toBe('dependency_upgrade')
    expect(remediationTypeOf('Code Fix')).toBe('code_fix')
  })
})

describe('an unknown value', () => {
  test.each(['delete_the_internet', '', null, undefined, 'constructor', 'toString'])(
    'type %s is Other, never code_fix', (raw) => {
      expect(remediationTypeOf(raw)).toBe('other')
      expect(remediationTypeLabel(raw)).toBe('Other')
      expect(codefixSupported(raw)).toBe(false)
    })

  test('an unknown complexity is shown as written', () => {
    expect(fixComplexityOf('impossible')).toBeNull()
    expect(fixComplexityLabel('impossible')).toBe('impossible')
  })
})
