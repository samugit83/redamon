/**
 * The vault's envelope for a secret of the instance, which has no project whose key could wrap it:
 * the access keys of private plugins. Server only.
 *
 *   master key (crypto.ts)
 *     wraps the row's data key  (associated data: version, "core_access_key", plugin, row, sources, "data_key")
 *       encrypts the secret     (associated data: the same, "payload")
 *
 * The associated data names the row, the plugin the key was pasted for and the repositories it may be
 * used on, so a row copied under another id, given to another plugin or widened to another
 * repository does not open.
 */
import {
  VAULT_FORMAT_VERSION, VaultError, keyIdOf, newKey, openPayload, readMasterKey, sealPayload, unwrapKey, wrapKey,
} from './crypto'

export interface AccessKeyPlace {
  rowId: string
  pastedForPluginId: string
  sources: readonly string[]
}

export interface SealedSecret {
  keyId: string
  formatVersion: number
  nonce: Uint8Array<ArrayBuffer>
  ciphertext: Uint8Array<ArrayBuffer>
  wrappedDataKey: Uint8Array<ArrayBuffer>
}

function aad(label: 'data_key' | 'payload', place: AccessKeyPlace): Buffer {
  return Buffer.from(JSON.stringify(
    [VAULT_FORMAT_VERSION, 'core_access_key', place.pastedForPluginId, place.rowId, place.sources, label]))
}

const bytes = (b: Buffer) => new Uint8Array(b)

export function sealAccessKey(token: string, place: AccessKeyPlace): SealedSecret {
  const master = readMasterKey()
  const dataKey = newKey()
  const plain = Buffer.from(token, 'utf8')
  try {
    const { nonce, ciphertext } = sealPayload(dataKey, plain, aad('payload', place))
    return {
      keyId: keyIdOf(master),
      formatVersion: VAULT_FORMAT_VERSION,
      nonce: bytes(nonce),
      ciphertext: bytes(ciphertext),
      wrappedDataKey: bytes(wrapKey(master, dataKey, aad('data_key', place))),
    }
  } finally {
    for (const secret of [master, dataKey, plain]) secret.fill(0)
  }
}

export function openAccessKey(sealed: SealedSecret, place: AccessKeyPlace): string {
  if (sealed.formatVersion !== VAULT_FORMAT_VERSION) {
    throw new VaultError('vault_format_unknown', 'The vault row was written by another version of RedAmon.')
  }
  const master = readMasterKey()
  let dataKey: Buffer | null = null
  let plain: Buffer | null = null
  try {
    // Another master key would fail to unwrap too, but as "does not decrypt", which reads as damage.
    if (sealed.keyId !== keyIdOf(master)) {
      throw new VaultError('vault_key_invalid', "The vault's key file is not the one this row was encrypted with.")
    }
    dataKey = unwrapKey(master, Buffer.from(sealed.wrappedDataKey), aad('data_key', place))
    plain = openPayload(dataKey, Buffer.from(sealed.nonce), Buffer.from(sealed.ciphertext), aad('payload', place))
    return plain.toString('utf8')
  } finally {
    for (const secret of [master, dataKey, plain]) secret?.fill(0)
  }
}
