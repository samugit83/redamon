import { describe, test, expect } from 'vitest'
import { PLUGIN_PLATFORM_VERSION } from './platformVersion'
import { parseVersion, satisfies } from '@/lib/semver'

describe('the platform version', () => {
  test('is 1.2.0: the minor bump that added plugins from a repository of their own, with access that can end', () => {
    expect(PLUGIN_PLATFORM_VERSION).toBe('1.2.0')
  })

  test.each(['>=1.0.0 <2.0.0', '>=1.1.0 <2.0.0'])('still runs plugins written for %s', (range) => {
    expect(satisfies(PLUGIN_PLATFORM_VERSION, range)).toBe(true)
  })

  test('is a strict x.y.z version', () => {
    expect(() => parseVersion(PLUGIN_PLATFORM_VERSION)).not.toThrow()
  })
})
