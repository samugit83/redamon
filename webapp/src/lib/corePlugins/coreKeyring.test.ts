/**
 * The generated Core keyring and the test keys it refuses. The updater's copy is held to the
 * same source by tests/test_core_keyrings.py.
 *
 * @vitest-environment node
 */
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, expect } from 'vitest'
import { CORE_KEYS, CORE_KEYRING_NOT_SET, FIXTURE_KEY_IDS } from './coreKeyring'

const fixture = JSON.parse(
  readFileSync(join(__dirname, '../../../../tests/fixtures/core_keys/fixture_keys.json'), 'utf8'),
) as { keys: { use: string; keyId: string; seed: string; publicKey: string }[] }

describe('coreKeyring', () => {
  test('every shipped key gives Core trust', () => {
    for (const k of CORE_KEYS) expect(k.trust).toBe('core')
    expect(CORE_KEYRING_NOT_SET).toBe('Core keyring not set')
  })

  test('every fixture key is on the refused list, and nothing else is', () => {
    expect(fixture.keys.map((k) => k.keyId)).toEqual(FIXTURE_KEY_IDS)
  })

  test.each(fixture.keys.map((k) => [k.use, k] as const))('the %s fixture is one real Ed25519 pair', (_use, k) => {
    const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(k.seed, 'base64')])
    const jwk = createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })).export({ format: 'jwk' })
    const raw = Buffer.from(jwk.x as string, 'base64url')
    expect(raw.toString('base64')).toBe(k.publicKey)
    expect(createHash('sha256').update(raw).digest('hex').slice(0, 16)).toBe(k.keyId)
  })
})
