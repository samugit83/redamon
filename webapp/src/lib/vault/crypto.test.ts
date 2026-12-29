/**
 * The vault's cryptography (session 64, feature document D4, SEC-17): AES-256-GCM with a random
 * key per row and a random 96-bit nonce per encryption, every ciphertext bound to its place, and
 * the master key read from the file `REDAMON_VAULT_KEY` names, failing closed.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, rmSync, writeFileSync, chmodSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import {
  DEFAULT_VAULT_KEY_PATH, VAULT_FORMAT_VERSION, VaultError, keyIdOf, masterKeyPath, openPayload, projectKeyAad, readKeyFile,
  readMasterKey, rowAad, sealPayload, unwrapKey, wrapKey,
} from './crypto'

const PLACE = { formatVersion: VAULT_FORMAT_VERSION, tenantId: 'tenant-a', projectId: 'project-a', rowId: 'row-1', kind: 'example' }

describe('the master key file', () => {
  let dir: string
  beforeEach(() => { dir = mkdtempSync(path.join(tmpdir(), 'vault-key-')) })
  afterEach(() => rmSync(dir, { recursive: true, force: true }))

  const keyFile = (content: string) => {
    const file = path.join(dir, 'redamon_vault.key')
    writeFileSync(file, content)
    chmodSync(file, 0o600)
    return file
  }

  test('64 hex characters and a newline give the 32 bytes', () => {
    const hex = randomBytes(32).toString('hex')
    const key = readMasterKey({ REDAMON_VAULT_KEY: keyFile(`${hex}\n`) })
    expect(key).toEqual(Buffer.from(hex, 'hex'))
  })

  test('the variable holds a path only; unset, the file in the webapp\'s vault folder is read', () => {
    expect(DEFAULT_VAULT_KEY_PATH).toBe('/run/secrets/redamon_vault/redamon_vault.key')
    const err = (() => { try { readMasterKey({}) } catch (e) { return e } })()
    expect(err).toBeInstanceOf(VaultError)
    expect((err as VaultError).code).toBe('vault_key_missing')
  })

  test.each([
    ['empty', ''],
    ['short', 'ab'.repeat(31)],
    ['long', 'ab'.repeat(33)],
    ['not hex', 'zz'.repeat(32)],
    ['the key itself in the variable', 'x'],
  ])('a malformed key file (%s) refuses with vault_key_invalid', (_name, content) => {
    expect(() => readMasterKey({ REDAMON_VAULT_KEY: keyFile(content) })).toThrow(expect.objectContaining({ code: 'vault_key_invalid' }))
  })

  test("the key's path is the variable's, or the bind's default when it is unset or empty", () => {
    expect(masterKeyPath({})).toBe(DEFAULT_VAULT_KEY_PATH)
    expect(masterKeyPath({ REDAMON_VAULT_KEY: '' })).toBe(DEFAULT_VAULT_KEY_PATH)
    expect(masterKeyPath({ REDAMON_VAULT_KEY: '/x/y/redamon_vault.key' })).toBe('/x/y/redamon_vault.key')
  })

  test('a key file read by its path refuses as the master key does', () => {
    const hex = randomBytes(32).toString('hex')
    const file = keyFile(`${hex}\n`)
    expect(readKeyFile(file)).toEqual(Buffer.from(hex, 'hex'))
    expect(readKeyFile(file)).toEqual(readMasterKey({ REDAMON_VAULT_KEY: file }))
    expect(() => readKeyFile(path.join(dir, 'absent.key'))).toThrow(expect.objectContaining({ code: 'vault_key_missing' }))
    expect(() => readKeyFile(keyFile('zz'.repeat(32)))).toThrow(expect.objectContaining({ code: 'vault_key_invalid' }))
  })

  test('a missing file refuses with vault_key_missing, and the message never holds key material', () => {
    try {
      readMasterKey({ REDAMON_VAULT_KEY: path.join(dir, 'absent.key') })
      expect.unreachable()
    } catch (e) {
      expect((e as VaultError).code).toBe('vault_key_missing')
    }
    const hex = 'cd'.repeat(31) + 'zz'
    try {
      readMasterKey({ REDAMON_VAULT_KEY: keyFile(hex) })
      expect.unreachable()
    } catch (e) {
      expect(String((e as Error).message)).not.toContain('cdcd')
    }
  })
})

describe('sealing a row', () => {
  const dataKey = randomBytes(32)

  test('a payload opens under the same key and place', () => {
    const sealed = sealPayload(dataKey, Buffer.from('the secret'), rowAad('payload', PLACE))
    expect(sealed.nonce).toHaveLength(12)
    expect(openPayload(dataKey, sealed.nonce, sealed.ciphertext, rowAad('payload', PLACE)).toString()).toBe('the secret')
  })

  test('every encryption draws a new nonce: the same payload twice gives two ciphertexts', () => {
    const a = sealPayload(dataKey, Buffer.from('same'), rowAad('payload', PLACE))
    const b = sealPayload(dataKey, Buffer.from('same'), rowAad('payload', PLACE))
    expect(a.nonce.equals(b.nonce)).toBe(false)
    expect(a.ciphertext.equals(b.ciphertext)).toBe(false)
  })

  test.each([
    ['another project', { projectId: 'project-b' }],
    ['another tenant', { tenantId: 'tenant-b' }],
    ['another row', { rowId: 'row-2' }],
    ['another kind', { kind: 'credential' }],
    ['another format version', { formatVersion: VAULT_FORMAT_VERSION + 1 }],
  ])('a row copied to %s fails to decrypt', (_name, change) => {
    const sealed = sealPayload(dataKey, Buffer.from('secret'), rowAad('payload', PLACE))
    expect(() => openPayload(dataKey, sealed.nonce, sealed.ciphertext, rowAad('payload', { ...PLACE, ...change })))
      .toThrow(expect.objectContaining({ code: 'vault_decrypt_failed' }))
  })

  test('the payload and its data key carry different associated data, so one never opens as the other', () => {
    expect(rowAad('payload', PLACE).equals(rowAad('data_key', PLACE))).toBe(false)
    const wrapped = wrapKey(randomBytes(32), dataKey, rowAad('data_key', PLACE))
    expect(() => unwrapKey(randomBytes(32), wrapped, rowAad('data_key', PLACE))).toThrow(expect.objectContaining({ code: 'vault_decrypt_failed' }))
  })

  test('a field that holds a separator cannot pose as two fields', () => {
    const a = rowAad('payload', { ...PLACE, tenantId: 'a","b', projectId: 'c' })
    const b = rowAad('payload', { ...PLACE, tenantId: 'a', projectId: 'b","c' })
    expect(a.equals(b)).toBe(false)
  })

  test('a changed byte in the ciphertext or the tag fails', () => {
    const sealed = sealPayload(dataKey, Buffer.from('secret'), rowAad('payload', PLACE))
    for (const i of [0, sealed.ciphertext.length - 1]) {
      const bad = Buffer.from(sealed.ciphertext)
      bad[i] ^= 1
      expect(() => openPayload(dataKey, sealed.nonce, bad, rowAad('payload', PLACE))).toThrow(VaultError)
    }
  })
})

describe('wrapping keys', () => {
  test('a project key wrapped by the master key opens only for its tenant and project', () => {
    const master = randomBytes(32)
    const projectKey = randomBytes(32)
    const wrapped = wrapKey(master, projectKey, projectKeyAad({ tenantId: 't', projectId: 'p' }))
    expect(wrapped).toHaveLength(12 + 32 + 16)
    expect(unwrapKey(master, wrapped, projectKeyAad({ tenantId: 't', projectId: 'p' }))).toEqual(projectKey)
    expect(() => unwrapKey(master, wrapped, projectKeyAad({ tenantId: 't2', projectId: 'p' }))).toThrow(VaultError)
    expect(() => unwrapKey(master, wrapped, projectKeyAad({ tenantId: 't', projectId: 'p2' }))).toThrow(VaultError)
    expect(() => unwrapKey(randomBytes(32), wrapped, projectKeyAad({ tenantId: 't', projectId: 'p' }))).toThrow(VaultError)
  })

  test('an emptied wrapped key (a destroyed project key) never unwraps', () => {
    expect(() => unwrapKey(randomBytes(32), Buffer.alloc(0), projectKeyAad({ tenantId: 't', projectId: 'p' })))
      .toThrow(expect.objectContaining({ code: 'vault_decrypt_failed' }))
  })

  test('a key id names its key without revealing it', () => {
    const key = randomBytes(32)
    expect(keyIdOf(key)).toMatch(/^[0-9a-f]{16}$/)
    expect(keyIdOf(key)).toBe(keyIdOf(Buffer.from(key)))
    expect(keyIdOf(randomBytes(32))).not.toBe(keyIdOf(key))
    expect(key.toString('hex')).not.toContain(keyIdOf(key))
  })
})
