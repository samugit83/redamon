import { createHash, createPublicKey, type KeyObject } from 'crypto'
import { CORE_KEYS, FIXTURE_KEY_IDS } from '@/lib/corePlugins/coreKeyring'
import { now } from './clock'

/**
 * The keys a plugin catalog may be signed with (TD-11). The official keys ship with the
 * platform, so a key is rotated by publishing the next one in a RedAmon release before
 * the plugin repository signs with it. An admin may trust more keys (a custom catalog,
 * an offline install signed with a development key) only through
 * PLUGINS_EXTRA_TRUSTED_KEYS; the Plugins page warns while such a catalog is in use.
 */
export interface TrustedKey {
  keyId: string
  /** The 32 raw bytes of the Ed25519 public key, base64. */
  publicKey: string
  /** ISO 8601; a signature checked at or after this moment is not trusted. */
  notAfter?: string
  /** The plugins this key may sign. The key decides a plugin's type, never a field of the plugin. */
  trust: 'sandboxed' | 'core'
}

export const OFFICIAL_KEYS: readonly TrustedKey[] = [
  // The `release` environment key of samugit83/redamon-plugins, made by its tools/gen_key.py on
  // 2026-10-11; the id is the first 16 hex digits of the key's sha256. Rotation: README.PLUGINS.md §6.4.
  { keyId: 'ee4a2df9065d36b1', publicKey: 'RfUjPbeO+6ftsMNGkM5CnM46XIwQs+yRcPy4m5msyFg=', trust: 'sandboxed' },
]

/**
 * The keys that sign the catalog of a Sandboxed plugin's own dist repository. Never part of
 * OFFICIAL_KEYS: official keys share one replay mark, so another catalog's serial would hide
 * the official one's.
 */
export const PRIVATE_CATALOG_KEYS: readonly TrustedKey[] = [
  { keyId: 'ed581eea42127faa', publicKey: 'xL7cA25iDvpIAUSGUH9TA1dyIVvNMVjoatgID9ioLhg=', trust: 'sandboxed' },
]

export const KEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/
const ENTRY_FIELDS = new Set(['keyId', 'publicKey', 'notAfter'])

function warn(message: string) {
  console.warn(`[plugins] PLUGINS_EXTRA_TRUSTED_KEYS: ${message}`)
}

/** The 32 raw bytes of a base64 Ed25519 public key, or null. */
export function rawKey(b64: unknown): Buffer | null {
  if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null
  const bytes = Buffer.from(b64, 'base64')
  return bytes.length === 32 ? bytes : null
}

function validEntry(e: unknown, index: number): TrustedKey | null {
  if (!e || typeof e !== 'object' || Array.isArray(e)) {
    warn(`entry ${index} is not an object; ignored`)
    return null
  }
  const o = e as Record<string, unknown>
  const unknown = Object.keys(o).filter((k) => !ENTRY_FIELDS.has(k))
  if (unknown.length) {
    warn(`entry ${index} has unknown fields (${unknown.join(', ')}); ignored`)
    return null
  }
  if (typeof o.keyId !== 'string' || !KEY_ID_RE.test(o.keyId)) {
    warn(`entry ${index} has no valid keyId; ignored`)
    return null
  }
  if (!rawKey(o.publicKey)) {
    warn(`key ${o.keyId} is not 32 base64 bytes of an Ed25519 public key; ignored`)
    return null
  }
  if (o.notAfter !== undefined && (typeof o.notAfter !== 'string' || Number.isNaN(Date.parse(o.notAfter)))) {
    warn(`key ${o.keyId} has an invalid notAfter; ignored`)
    return null
  }
  const out: TrustedKey = { keyId: o.keyId, publicKey: o.publicKey as string, trust: 'sandboxed' }
  if (o.notAfter !== undefined) out.notAfter = o.notAfter as string
  return out
}

/**
 * Why an environment variable may not name this key, or null. Its id would shadow a shipped key;
 * its bytes, under any id, would give a shipped key a second trust or bring in a test key whose
 * private half is public.
 */
export function reservedKey(
  key: Pick<TrustedKey, 'keyId' | 'publicKey'>,
  official: readonly TrustedKey[] = OFFICIAL_KEYS,
): string | null {
  const raw = rawKey(key.publicKey)
  const is = (keys: readonly TrustedKey[]) =>
    keys.some((k) => k.keyId === key.keyId || (raw !== null && rawKey(k.publicKey)?.equals(raw)))
  if (is(official) || is(OFFICIAL_KEYS)) return 'is an official key or has its id'
  if (is(PRIVATE_CATALOG_KEYS)) return 'is the private-catalog key or has its id'
  if (is(CORE_KEYS)) return 'is a Core key or has its id'
  // A fixture key's id is derived from its bytes, so its id is all this needs to know it by.
  const derived = raw && createHash('sha256').update(raw).digest('hex').slice(0, 16)
  if (FIXTURE_KEY_IDS.some((id) => id === key.keyId || id === derived)) return 'is a test fixture key'
  return null
}

/** The admin's extra keys, Sandboxed trust only; a value that cannot be read adds nothing. */
export function extraKeys(official: readonly TrustedKey[] = OFFICIAL_KEYS): TrustedKey[] {
  const raw = (process.env.PLUGINS_EXTRA_TRUSTED_KEYS ?? '').trim()
  if (!raw) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    warn('is not valid JSON; no extra key is trusted')
    return []
  }
  if (!Array.isArray(parsed)) {
    warn('must be a JSON array of {keyId, publicKey, notAfter?}; no extra key is trusted')
    return []
  }
  const out: TrustedKey[] = []
  parsed.forEach((e, i) => {
    const k = validEntry(e, i)
    if (!k) return
    const reserved = reservedKey(k, official)
    if (reserved) {
      warn(`key ${k.keyId} ${reserved}; ignored`)
      return
    }
    if (out.some((x) => x.keyId === k.keyId)) {
      warn(`key ${k.keyId} is listed twice; the first is used`)
      return
    }
    out.push(k)
  })
  return out
}

function usable(k: TrustedKey): boolean {
  return k.notAfter === undefined || now().getTime() < Date.parse(k.notAfter)
}

function toKeyObject(k: TrustedKey): KeyObject | null {
  const raw = rawKey(k.publicKey)
  if (!raw) return null
  try {
    return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' })
  } catch {
    return null
  }
}

/**
 * The key `keyId` names, among `official` and then the admin's extra keys. The extra keys count
 * only beside Sandboxed keyrings: they never give Core trust, whichever keyring is passed.
 */
export function findTrustedKey(
  keyId: string,
  official: readonly TrustedKey[] = OFFICIAL_KEYS,
): { key: KeyObject; official: boolean; trust: TrustedKey['trust'] } | null {
  const o = official.find((k) => k.keyId === keyId)
  if (o) {
    const key = usable(o) ? toKeyObject(o) : null
    return key ? { key, official: true, trust: o.trust } : null
  }
  if (official.some((k) => k.trust !== 'sandboxed')) return null
  const e = extraKeys(official).find((k) => k.keyId === keyId)
  if (!e || !usable(e)) return null
  const key = toKeyObject(e)
  return key ? { key, official: false, trust: e.trust } : null
}
