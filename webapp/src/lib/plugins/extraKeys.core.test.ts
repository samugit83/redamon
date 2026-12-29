/**
 * An extra trusted key may be neither a Core nor a private-catalog key, by id or by its bytes: it
 * would stand in for that key, or give it a second trust. The Core keyring is mocked, so this
 * holds for any key it ever ships.
 *
 * @vitest-environment node
 */
import { describe, test, expect, afterEach, vi } from 'vitest'
import { makeKeyPair } from './__testing__/ed25519'

vi.mock('@/lib/corePlugins/coreKeyring', () => ({
  CORE_KEYS: [{ keyId: 'c0c0c0c0c0c0c0c0', publicKey: Buffer.alloc(32, 7).toString('base64'), trust: 'core' }],
  FIXTURE_KEY_IDS: [],
}))

import { CORE_KEYS } from '@/lib/corePlugins/coreKeyring'
import { OFFICIAL_KEYS, PRIVATE_CATALOG_KEYS, extraKeys, findTrustedKey } from './keyring'

afterEach(() => {
  delete process.env.PLUGINS_EXTRA_TRUSTED_KEYS
  vi.restoreAllMocks()
})

describe('PLUGINS_EXTRA_TRUSTED_KEYS and the Core keyring', () => {
  describe.each([
    ['an official key', OFFICIAL_KEYS[0], /is an official key/],
    ['the private-catalog key', PRIVATE_CATALOG_KEYS[0], /is the private-catalog key/],
    ['a Core key', CORE_KEYS[0], /is a Core key/],
  ])('%s', (_name, shipped, message) => {
    test.each([
      ['its id on another key', { keyId: shipped.keyId, publicKey: makeKeyPair().publicKeyRawB64 }],
      ['its bytes under another id', { keyId: 'renamed', publicKey: shipped.publicKey }],
      // base64 has several spellings of the same bytes when the padding is left out.
      ['its bytes in another spelling', { keyId: 'renamed', publicKey: shipped.publicKey.replace(/=+$/, '') }],
    ])('%s is refused with a named warning', (_what, entry) => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      process.env.PLUGINS_EXTRA_TRUSTED_KEYS = JSON.stringify([entry])
      expect(extraKeys()).toEqual([])
      expect(warn.mock.calls[0][0]).toMatch(message)
    })
  })

  test('an extra key is never found beside the Core keyring', () => {
    const kp = makeKeyPair('admin-key')
    process.env.PLUGINS_EXTRA_TRUSTED_KEYS = JSON.stringify([{ keyId: kp.keyId, publicKey: kp.publicKeyRawB64 }])
    expect(findTrustedKey('admin-key')?.trust).toBe('sandboxed')
    expect(findTrustedKey('admin-key', CORE_KEYS)).toBeNull()
  })

  test('the Sandboxed lookup never finds the Core key itself', () => {
    expect(findTrustedKey('c0c0c0c0c0c0c0c0')).toBeNull()
  })
})
