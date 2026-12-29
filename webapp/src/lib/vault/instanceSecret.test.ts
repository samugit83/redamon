/**
 * The encryption of an access key: bound to its row, its plugin and its repositories, and closed
 * without the master key.
 *
 * @vitest-environment node
 */
import { rmSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { makeVaultKey } from './__testing__/vaultKeyFile'
import { openAccessKey, sealAccessKey } from './instanceSecret'

const TOKEN = 'github_pat_not_a_real_token_000000000000'
const PLACE = { rowId: 'row-1', pastedForPluginId: 'example', sources: ['redamon-dist/redamon-dist-example'] }

let vault: ReturnType<typeof makeVaultKey>
beforeEach(() => { vault = makeVaultKey() })
afterEach(() => vault.remove())

const code = (code: string) => expect.objectContaining({ code })

describe('an access key', () => {
  it('opens in its own place, and no column holds it in the clear', () => {
    const sealed = sealAccessKey(TOKEN, PLACE)
    expect(openAccessKey(sealed, PLACE)).toBe(TOKEN)
    for (const column of [sealed.nonce, sealed.ciphertext, sealed.wrappedDataKey]) {
      expect(Buffer.from(column).includes(TOKEN.slice(0, 12))).toBe(false)
    }
    expect(sealed.keyId).toMatch(/^[0-9a-f]{16}$/)
  })

  it('is never encrypted twice the same way', () => {
    const [a, b] = [sealAccessKey(TOKEN, PLACE), sealAccessKey(TOKEN, PLACE)]
    expect(Buffer.from(a.ciphertext).equals(Buffer.from(b.ciphertext))).toBe(false)
    expect(Buffer.from(a.wrappedDataKey).equals(Buffer.from(b.wrappedDataKey))).toBe(false)
  })

  it.each([
    ['copied to another row', { rowId: 'row-2' }],
    ['given to another plugin', { pastedForPluginId: 'other' }],
    ['widened to another repository', { sources: [...PLACE.sources, 'redamon-dist/redamon-dist-other'] }],
    ['pointed at another repository', { sources: ['redamon-dist/redamon-dist-other'] }],
  ])('%s does not open', (_what, change) => {
    const sealed = sealAccessKey(TOKEN, PLACE)
    expect(() => openAccessKey(sealed, { ...PLACE, ...change })).toThrow(code('vault_decrypt_failed'))
  })

  it.each(['nonce', 'ciphertext', 'wrappedDataKey'] as const)('with a changed %s does not open', (column) => {
    const sealed = sealAccessKey(TOKEN, PLACE)
    sealed[column][0] ^= 1
    expect(() => openAccessKey(sealed, PLACE)).toThrow(code('vault_decrypt_failed'))
  })

  it('written by another version says so', () => {
    expect(() => openAccessKey({ ...sealAccessKey(TOKEN, PLACE), formatVersion: 2 }, PLACE)).toThrow(code('vault_format_unknown'))
  })

  it('needs the master key at every read: a replaced or missing file refuses the next one', () => {
    const sealed = sealAccessKey(TOKEN, PLACE)
    vault.replace()
    expect(() => openAccessKey(sealed, PLACE)).toThrow(code('vault_key_invalid'))
    rmSync(vault.file)
    expect(() => openAccessKey(sealed, PLACE)).toThrow(code('vault_key_missing'))
    expect(() => sealAccessKey(TOKEN, PLACE)).toThrow(code('vault_key_missing'))
  })
})
