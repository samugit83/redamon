/**
 * An extra trusted key may not carry the id of a Core or a private-catalog key: it would stand
 * in for that key wherever a key is looked up by id. The Core keyring is mocked, so this holds
 * for any key it ever ships.
 *
 * @vitest-environment node
 */
import { describe, test, expect, afterEach, vi } from 'vitest'
import { makeKeyPair } from './__testing__/ed25519'

vi.mock('@/lib/corePlugins/coreKeyring', () => ({
  CORE_KEYS: [{ keyId: 'c0c0c0c0c0c0c0c0', publicKey: Buffer.alloc(32, 7).toString('base64'), trust: 'core' }],
  FIXTURE_KEY_IDS: [],
}))

import { extraKeys, findTrustedKey } from './keyring'

afterEach(() => {
  delete process.env.PLUGINS_EXTRA_TRUSTED_KEYS
  vi.restoreAllMocks()
})

describe('PLUGINS_EXTRA_TRUSTED_KEYS and the Core keyring', () => {
  test('a Core key id is refused with a named warning', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const kp = makeKeyPair('c0c0c0c0c0c0c0c0')
    process.env.PLUGINS_EXTRA_TRUSTED_KEYS = JSON.stringify([{ keyId: kp.keyId, publicKey: kp.publicKeyRawB64 }])
    expect(extraKeys()).toEqual([])
    expect(warn.mock.calls[0][0]).toMatch(/has the id of a Core key/)
  })

  test('the Sandboxed lookup never finds the Core key itself', () => {
    expect(findTrustedKey('c0c0c0c0c0c0c0c0')).toBeNull()
  })
})
