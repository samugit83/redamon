/**
 * The vault's cryptography (session 64; feature document D4, SEC-17). Server only.
 *
 * Envelope encryption with AES-256-GCM through Node's `crypto`:
 *   master key (a file mounted into the webapp only)
 *     wraps each project's key   (associated data: version, "project_key", tenant, project)
 *       wraps each row's data key (associated data: version, "data_key", tenant, project, row, kind)
 *         encrypts the row        (associated data: version, "payload", tenant, project, row, kind)
 * Every encryption draws a random 96-bit nonce. The associated data is built from what the CALLER
 * expects (the project it acts on, its owner, the row it asked for), never from the row's own
 * columns, so a row copied to another project or tenant, or a kind relabelled, fails to decrypt.
 *
 * The master key is read from the file `REDAMON_VAULT_KEY` names (a path, never the key: an
 * `environment:` value is what `docker inspect` shows) on every operation, so a key file that goes
 * away refuses the next call instead of living on in a module variable. 64 hex characters, as
 * `ensure_auth_secrets` writes them.
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const VAULT_FORMAT_VERSION = 1
/**
 * The key file inside the read-only bind of secrets/vault/ (docker-compose.yml, webapp only). The
 * folder is always there, so a webapp with no key file still starts and only the vault refuses.
 */
export const DEFAULT_VAULT_KEY_PATH = '/run/secrets/redamon_vault/redamon_vault.key'

const KEY_BYTES = 32
const NONCE_BYTES = 12
const TAG_BYTES = 16
const KEY_FILE = /^([0-9a-fA-F]{64})\s*$/

export type VaultErrorCode =
  | 'vault_key_missing'
  | 'vault_key_invalid'
  | 'vault_project_key_missing'
  | 'vault_project_key_destroyed'
  | 'vault_row_missing'
  | 'vault_decrypt_failed'
  | 'vault_format_unknown'
  | 'vault_too_large'
  | 'vault_metadata_mismatch'

/** A refusal of the vault. Its message names the reason only, never a key, a path's content or a value. */
export class VaultError extends Error {
  readonly code: VaultErrorCode

  constructor(code: VaultErrorCode, message: string) {
    super(message)
    this.name = 'VaultError'
    this.code = code
  }
}

/**
 * The master key file's path. The one reader of `REDAMON_VAULT_KEY` in the webapp
 * (tests/test_vault_key_only_in_webapp.py): the store finds the rotation's next key beside it.
 */
export function masterKeyPath(env: Record<string, string | undefined> = process.env): string {
  return env.REDAMON_VAULT_KEY || DEFAULT_VAULT_KEY_PATH
}

/** The master key, read now from the file the environment names. */
export function readMasterKey(env: Record<string, string | undefined> = process.env): Buffer {
  return readKeyFile(masterKeyPath(env))
}

/** A master key file as `ensure_auth_secrets` writes it, read now; the refusals name no path or content. */
export function readKeyFile(file: string): Buffer {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    throw new VaultError('vault_key_missing', "The vault's key file cannot be read: ./redamon.sh update creates it and lets the webapp read it.")
  }
  const hex = KEY_FILE.exec(text)?.[1]
  if (!hex) throw new VaultError('vault_key_invalid', "The vault's key file is not 64 hexadecimal characters.")
  return Buffer.from(hex, 'hex')
}

/** A key's public name: the first 64 bits of an HMAC under the key itself. */
export function keyIdOf(key: Buffer): string {
  return createHmac('sha256', key).update('redamon-vault-key-id').digest('hex').slice(0, 16)
}

export interface ProjectPlace {
  tenantId: string
  projectId: string
}

export interface RowPlace extends ProjectPlace {
  formatVersion: number
  rowId: string
  kind: string
}

// JSON arrays: a field that holds a quote or a comma stays one field.
export function projectKeyAad({ tenantId, projectId }: ProjectPlace): Buffer {
  return Buffer.from(JSON.stringify([VAULT_FORMAT_VERSION, 'project_key', tenantId, projectId]))
}

export function rowAad(label: 'data_key' | 'payload', p: RowPlace): Buffer {
  return Buffer.from(JSON.stringify([p.formatVersion, label, p.tenantId, p.projectId, p.rowId, p.kind]))
}

function encrypt(key: Buffer, plaintext: Buffer, aad: Buffer): { nonce: Buffer; ciphertext: Buffer } {
  const nonce = randomBytes(NONCE_BYTES)
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES })
  cipher.setAAD(aad)
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return { nonce, ciphertext: Buffer.concat([body, cipher.getAuthTag()]) }
}

function decrypt(key: Buffer, nonce: Buffer, ciphertext: Buffer, aad: Buffer): Buffer {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES || ciphertext.length < TAG_BYTES) {
    throw new VaultError('vault_decrypt_failed', 'The vault row does not decrypt.')
  }
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES })
    decipher.setAAD(aad)
    decipher.setAuthTag(ciphertext.subarray(ciphertext.length - TAG_BYTES))
    return Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - TAG_BYTES)), decipher.final()])
  } catch {
    throw new VaultError('vault_decrypt_failed', 'The vault row does not decrypt.')
  }
}

/** A key wrapped by another: nonce, ciphertext and tag in one value. */
export function wrapKey(wrapping: Buffer, key: Buffer, aad: Buffer): Buffer {
  const { nonce, ciphertext } = encrypt(wrapping, key, aad)
  return Buffer.concat([nonce, ciphertext])
}

export function unwrapKey(wrapping: Buffer, wrapped: Buffer, aad: Buffer): Buffer {
  if (wrapped.length !== NONCE_BYTES + KEY_BYTES + TAG_BYTES) {
    throw new VaultError('vault_decrypt_failed', 'The vault row does not decrypt.')
  }
  return decrypt(wrapping, wrapped.subarray(0, NONCE_BYTES), wrapped.subarray(NONCE_BYTES), aad)
}

export function sealPayload(dataKey: Buffer, plaintext: Buffer, aad: Buffer): { nonce: Buffer; ciphertext: Buffer } {
  return encrypt(dataKey, plaintext, aad)
}

export function openPayload(dataKey: Buffer, nonce: Buffer, ciphertext: Buffer, aad: Buffer): Buffer {
  return decrypt(dataKey, nonce, ciphertext, aad)
}

export function newKey(): Buffer {
  return randomBytes(KEY_BYTES)
}
