/**
 * One Core contract version in three languages: a service, the webapp and redamon.sh must
 * refuse the same plugins.
 *
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseVersion } from '@/lib/semver'
import { CORE_HOOKS_VERSION } from './version'

const ROOT = join(__dirname, '../../../..')

function declared(file: string, pattern: RegExp): string[] {
  return [...readFileSync(join(ROOT, file), 'utf8').matchAll(pattern)].map((m) => m[1])
}

describe('Core contract version parity', () => {
  test('it is a plain x.y.z version', () => {
    expect(() => parseVersion(CORE_HOOKS_VERSION)).not.toThrow()
  })

  test('core_hooks declares the webapp version, once', () => {
    expect(declared('core_hooks/version.py', /^CORE_HOOKS_VERSION = "([^"]+)"$/gm)).toEqual([CORE_HOOKS_VERSION])
  })

  test('redamon.sh declares the webapp version, once', () => {
    expect(declared('redamon.sh', /^CORE_HOOKS_VERSION="([^"]+)"/gm)).toEqual([CORE_HOOKS_VERSION])
  })
})
