/**
 * The access key's strict parse. The fixture is shared with the tool that makes the keys, so the
 * two cannot drift.
 *
 * @vitest-environment node
 */
import { describe, expect, test } from 'vitest'
import fixture from '../__fixtures__/access_keys.json'
import updaterKeys from '../../../../../services/core_updater/core_keys.json'
import { DIST_OWNERS } from '@/lib/corePlugins/coreKeyring'
import { AccessKeyError, distRepositoryRefusal, parseAccessKey } from './accessKey'

function refusal(value: unknown): AccessKeyError {
  try {
    parseAccessKey(value)
  } catch (e) {
    expect(e).toBeInstanceOf(AccessKeyError)
    return e as AccessKeyError
  }
  throw new Error('the key was accepted')
}

describe('parseAccessKey', () => {
  test.each(fixture.valid.map((v) => [v.name, v] as const))('a key with %s', (_name, v) => {
    expect(parseAccessKey(v.key)).toEqual({ repositories: v.repositories, token: v.token })
  })

  test.each(fixture.invalid.map((v) => [v.name, v] as const))('refuses %s, naming the part', (_name, v) => {
    expect(refusal(v.key).part).toBe(v.part)
  })

  test.each([undefined, null, 1, {}, ['rdmk1.']])('refuses a value that is not text: %s', (value) => {
    expect(refusal(value).part).toBe('prefix')
  })

  test('no refusal repeats any part of the key', () => {
    for (const { key } of fixture.invalid) {
      const e = refusal(key)
      const said = `${e.message}${e.stack}${JSON.stringify(e)}`
      for (const piece of key.split('.').filter((p) => p.length > 8)) expect(said).not.toContain(piece)
      expect(said).not.toMatch(/github_pat_|ghp_/)
    }
  })
})

describe('the owners a private plugin may come from', () => {
  test('are compiled in, and the same in the updater', () => {
    expect(DIST_OWNERS).toEqual(['redamon-dist'])
    expect(updaterKeys.distOwners).toEqual(DIST_OWNERS)
  })

  test.each([
    ['redamon-dist/redamon-dist-echo', null],
    ['someone/redamon-dist-echo', 'owner'],
    ['redamon-dist/echo', 'repositories'],
    ['redamon-dist/redamon-dist-echo\n', 'repositories'],
    [undefined, 'repositories'],
  ])('%j: %s', (repository, expected) => {
    expect(distRepositoryRefusal(repository)).toBe(expected)
  })
})
