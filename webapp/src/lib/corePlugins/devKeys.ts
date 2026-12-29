import { now } from '@/lib/plugins/clock'
import { KEY_ID_RE, rawKey, reservedKey } from '@/lib/plugins/keyring'

/**
 * REDAMON_CORE_DEV_KEYS: the only way to trust another Core key, for a maintainer's own
 * builds. A key here verifies only a package staged by `core-plugin dev-install`, never a
 * download, and must end within 30 days: it gives root on the host to whoever holds it, so a
 * forgotten one must stop working by itself.
 */
export interface CoreDevKey {
  keyId: string
  publicKey: string
  notAfter: string
}

export const DEV_KEY_MAX_DAYS = 30
const ENTRY_FIELDS = new Set(['keyId', 'publicKey', 'notAfter'])
// One spelling of an instant, which the updater's Python reader accepts identically.
const INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/

function instant(v: unknown): number | null {
  if (typeof v !== 'string' || !INSTANT_RE.test(v)) return null
  const ms = Date.parse(v)
  // Date.parse rolls 31 February over to March; the round trip refuses it.
  return !Number.isNaN(ms) && new Date(ms).toISOString() === v.replace('Z', '.000Z') ? ms : null
}

/** The usable keys, and one line per refused entry. A problem names a position or an id, never the value. */
export function coreDevKeys(raw: string | undefined = process.env.REDAMON_CORE_DEV_KEYS): {
  keys: CoreDevKey[]
  problems: string[]
} {
  const text = (raw ?? '').trim()
  if (!text) return { keys: [], problems: [] }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return { keys: [], problems: ['REDAMON_CORE_DEV_KEYS is not valid JSON'] }
  }
  if (!Array.isArray(parsed)) {
    return { keys: [], problems: ['REDAMON_CORE_DEV_KEYS must be a JSON array of {keyId, publicKey, notAfter}'] }
  }
  const keys: CoreDevKey[] = []
  const problems: string[] = []
  parsed.forEach((e: unknown, i) => {
    const r = readEntry(e, i)
    if (typeof r === 'string') problems.push(r)
    else if (keys.some((k) => k.keyId === r.keyId)) problems.push(`key ${r.keyId} is listed twice; the first is used`)
    else keys.push(r)
  })
  return { keys, problems }
}

function readEntry(e: unknown, index: number): CoreDevKey | string {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `entry ${index} is not an object`
  const o = e as Record<string, unknown>
  if (Object.keys(o).some((k) => !ENTRY_FIELDS.has(k))) return `entry ${index} has an unknown field`
  if (typeof o.keyId !== 'string' || !KEY_ID_RE.test(o.keyId)) return `entry ${index} has no valid keyId`
  if (!rawKey(o.publicKey)) return `key ${o.keyId} is not 32 base64 bytes of an Ed25519 public key`
  const reserved = reservedKey({ keyId: o.keyId, publicKey: o.publicKey as string })
  if (reserved) return `key ${o.keyId} ${reserved}`
  const ends = instant(o.notAfter)
  if (ends === null) return `key ${o.keyId} needs a notAfter of the form YYYY-MM-DDTHH:MM:SSZ`
  const left = ends - now().getTime()
  if (left <= 0) return `key ${o.keyId} has ended`
  if (left > DEV_KEY_MAX_DAYS * 86_400_000) return `key ${o.keyId} ends more than ${DEV_KEY_MAX_DAYS} days ahead`
  return { keyId: o.keyId, publicKey: o.publicKey as string, notAfter: o.notAfter as string }
}
