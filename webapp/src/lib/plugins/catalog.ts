import { verify } from 'crypto'
import prisma from '@/lib/prisma'
import { safeErrorCode } from '@/lib/routeErrors'
import { compareVersions, parseVersion, satisfies } from '@/lib/semver'
import { distRepositoryRefusal, pluginIdOfRepository } from './access/accessKey'
import { now } from './clock'
import { FetchRemoteError, fetchRemote, type FetchResult } from './fetchRemote'
import { OFFICIAL_KEYS, PRIVATE_CATALOG_KEYS, findTrustedKey, type TrustedKey } from './keyring'
import { isPluginPermission } from './permissions'
import { parseCatalog, type CatalogRelease, type PluginCatalog } from './schemas/catalog'

/**
 * The signed plugin catalog (README.PLUGINS.md §6.2, TD-11).
 *
 * - `catalog.json.sig` is `{keyId, sig}`: a base64 Ed25519 signature over the EXACT bytes
 *   of `catalog.json`, checked against the trusted key it names.
 * - The highest accepted `serial` is kept in PluginPlatformState together with the bytes
 *   and signature of that catalog. A lower serial is not an error: the raw CDN can serve
 *   an older copy for minutes after a push (E5), so the stored last-good catalog is used
 *   and the replay logged (RV-45). It is verified again on every use, so a key removed
 *   from the keyring (or past its `notAfter`) still applies to it.
 * - One mark for all the official keys, so a catalog signed by a rotated-out key cannot be
 *   replayed under the newer key's serial; one mark per extra key, so a custom or
 *   development catalog (whose serial may be a Unix time) never holds the official one back;
 *   one per key and repository for the catalog of a distribution repository (distCatalog.ts),
 *   so one plugin's serial never holds back another's.
 * - A signature covers bytes, not a place: a catalog that names its repository is one of that
 *   repository, signed with a key of its own, and is never taken for the official one.
 * - A catalog never expires (the owner's decision of 2026-10-11): an `expires` field left
 *   by older CI is ignored. A replay of an old catalog is caught by the serial only, so an
 *   installation that never saw a newer one can be shown an older genuine catalog.
 * - Nothing here writes anything but the serial record.
 */
export const DEFAULT_CATALOG_URL = 'https://raw.githubusercontent.com/samugit83/redamon-plugins/master/catalog.json'
export const CATALOG_STATE_KEY = 'catalog.serial'
/**
 * No reader is handed a catalog downloaded longer ago than this. Revocation reaches reconcile and
 * lifecycle through it (README.PLUGINS.md, "Revocation"), so it is not raised without the owner's
 * sign-off (R#26).
 */
export const CATALOG_CACHE_MS = 60_000
/** Past this age a display reader (`staleOk`) still gets the cached answer, and one refresh starts. */
export const CATALOG_REVALIDATE_MS = 30_000
const SIGNATURE_FILE_MAX_BYTES = 4096

export type CatalogErrorCode =
  | 'catalog_unreachable'
  | 'signature_invalid'
  | 'unknown_key'
  | 'schema_invalid'
  /** A genuine catalog, of another place than the one it was read from. */
  | 'catalog_misplaced'
  /** Of a distribution repository: it is a Core plugin's. */
  | 'core_catalog'
export type CatalogWarning = 'extra_key' | 'replayed'

export class CatalogError extends Error {
  constructor(
    readonly code: CatalogErrorCode,
    message: string,
    readonly details?: string[],
    /** For `catalog_unreachable`: the download's refusal code. */
    readonly fetchCode?: string,
  ) {
    super(message)
    this.name = 'CatalogError'
  }
}

export interface LoadedCatalog {
  catalog: PluginCatalog
  keyId: string
  official: boolean
  serial: number
  warnings: CatalogWarning[]
  /** The repository a distribution catalog names as its own; absent for the official one and for a file like it. */
  repository?: string
}

export type CatalogSource = { source: 'official' } | { source: 'upload'; bytes: Buffer; sigBytes: Buffer }
export type CatalogFetch = (url: string, opts: { kind: 'catalog' }) => Promise<Pick<FetchResult, 'bytes'>>

type Db = Pick<typeof prisma, 'pluginPlatformState' | '$transaction'>

export interface CatalogDeps {
  fetch?: CatalogFetch
  officialKeys?: readonly TrustedKey[]
  privateKeys?: readonly TrustedKey[]
  db?: Db
  /** Skip the in-memory cache (tests, and a reload the admin asked for). */
  noCache?: boolean
  /**
   * A reader that only shows the catalog (the Plugins page, the icons). Between
   * CATALOG_REVALIDATE_MS and CATALOG_CACHE_MS it gets the cached answer at once while one refresh
   * runs; past CATALOG_CACHE_MS it waits for a fresh catalog like every reader, except that a
   * cached failure, which holds no catalog, is still answered at once. Reconcile and lifecycle
   * never set it.
   */
  staleOk?: boolean
}

export interface StoredCatalog {
  serial: number
  keyId: string
  bytes: string
  sig: string
  acceptedAt: string
}

export function catalogUrl(): string {
  return (process.env.PLUGINS_CATALOG_URL || '').trim() || DEFAULT_CATALOG_URL
}

type CatalogOutcome = LoadedCatalog | CatalogError

let cache: { at: number; url: string; result: CatalogOutcome } | null = null
// One download of the official catalog at a time: the page, its icons, the details drawer and the
// reconcile timer meeting an expired cache together share it.
let inflight: { url: string; promise: Promise<CatalogOutcome> } | null = null
// A load that began before clearCatalogCache() must not write its answer after it.
let generation = 0

export function clearCatalogCache(): void {
  cache = null
  inflight = null
  generation++
}

export interface Verified {
  catalog: PluginCatalog
  keyId: string
  official: boolean
}

function parseSignature(sigBytes: Buffer): { keyId: string; sig: Buffer } {
  const bad = (why: string) => new CatalogError('signature_invalid', `The catalog signature file is invalid: ${why}.`)
  if (sigBytes.length > SIGNATURE_FILE_MAX_BYTES) throw bad('too large')
  let o: unknown
  try {
    o = JSON.parse(sigBytes.toString('utf8'))
  } catch {
    throw bad('not JSON')
  }
  if (!o || typeof o !== 'object' || Array.isArray(o)) throw bad('not an object')
  const { keyId, sig } = o as Record<string, unknown>
  if (typeof keyId !== 'string' || !keyId) throw bad('no keyId')
  if (typeof sig !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(sig)) throw bad('no base64 sig')
  const raw = Buffer.from(sig, 'base64')
  if (raw.length !== 64) throw bad('an Ed25519 signature is 64 bytes')
  return { keyId, sig: raw }
}

/** The key that signed exactly these bytes. Nothing is read from them. */
export function verifySignature(bytes: Buffer, sigBytes: Buffer, officialKeys: readonly TrustedKey[]): { keyId: string; official: boolean } {
  const { keyId, sig } = parseSignature(sigBytes)
  const trusted = findTrustedKey(keyId, officialKeys)
  if (!trusted) {
    throw new CatalogError('unknown_key', `The catalog is signed with key "${keyId}", which this RedAmon does not trust.`)
  }
  if (!verify(null, bytes, trusted.key, sig)) {
    throw new CatalogError('signature_invalid', `The catalog signature does not match its contents (key "${keyId}").`)
  }
  return { keyId, official: trusted.official }
}

/** Signature, then schema; the serial is the caller's business. */
export function verifyCatalog(bytes: Buffer, sigBytes: Buffer, keys: readonly TrustedKey[]): Verified {
  const signer = verifySignature(bytes, sigBytes, keys)
  let json: unknown
  try {
    json = JSON.parse(bytes.toString('utf8'))
  } catch {
    throw new CatalogError('schema_invalid', 'The signed catalog is not JSON.')
  }
  const parsed = parseCatalog(json)
  if (!parsed.ok) {
    throw new CatalogError('schema_invalid', 'The signed catalog does not match the catalog schema.', parsed.errors)
  }
  return { catalog: parsed.value, ...signer }
}

export function result(v: Verified, replayed: boolean): LoadedCatalog {
  const warnings: CatalogWarning[] = []
  if (!v.official) warnings.push('extra_key')
  if (replayed) warnings.push('replayed')
  return { catalog: v.catalog, keyId: v.keyId, official: v.official, serial: v.catalog.serial, warnings }
}

const markKey = (v: Verified) => (v.official ? CATALOG_STATE_KEY : `${CATALOG_STATE_KEY}:extra:${v.keyId}`)

/** The mark of a distribution repository's catalog. */
export const distMarkKey = (keyId: string, repository: string) => `${CATALOG_STATE_KEY}:dist:${keyId}:${repository}`

function readStored(value: unknown): StoredCatalog | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const s = value as Record<string, unknown>
  if (!Number.isSafeInteger(s.serial) || typeof s.bytes !== 'string' || typeof s.sig !== 'string') return null
  return s as unknown as StoredCatalog
}

export interface CatalogBytes {
  bytes: Buffer
  sigBytes: Buffer
}

/**
 * Keeps the highest serial of a mark, with the bytes that carry it. The stored catalog when the one at
 * hand is older than it, else null. Under an advisory lock, so two loads at once compare against the
 * same stored value and the serial is never lowered. The caller verifies what it gets back.
 */
export async function keepNewest(
  key: string,
  { keyId, serial, bytes, sigBytes }: CatalogBytes & { keyId: string; serial: number },
  db: Db = prisma,
  counts: (stored: StoredCatalog) => boolean = () => true,
): Promise<CatalogBytes | null> {
  return db.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'plugins:' + key}))`
    const row = await tx.pluginPlatformState.findUnique({ where: { key } })
    const read = readStored(row?.value)
    const stored = read && counts(read) ? read : null
    if (stored && serial < stored.serial) {
      console.warn(
        `[plugins] catalog replay: fetched serial ${serial} is older than the accepted ` +
          `${stored.serial} (${key}); using the stored catalog`,
      )
      return { bytes: Buffer.from(stored.bytes, 'base64'), sigBytes: Buffer.from(stored.sig, 'base64') }
    }
    if (!stored || serial > stored.serial) {
      const value: StoredCatalog = {
        serial,
        keyId,
        bytes: bytes.toString('base64'),
        sig: sigBytes.toString('base64'),
        acceptedAt: now().toISOString(),
      }
      await tx.pluginPlatformState.upsert({
        where: { key },
        create: { key, value: value as never },
        update: { value: value as never },
      })
    }
    return null
  })
}

/** What a catalog that isn't one of a distribution repository answers, once its mark is settled. */
async function settleSerial(
  v: Verified,
  bytes: Buffer,
  sigBytes: Buffer,
  officialKeys: readonly TrustedKey[],
  db: Db,
): Promise<LoadedCatalog> {
  if (v.catalog.source !== undefined) {
    throw new CatalogError('catalog_misplaced', `This is the catalog of ${v.catalog.source}, not the plugin catalog.`)
  }
  // The official mark counts only while the key that set it is official: earlier code kept
  // every key's mark under this name, and a key taken out of the keyring (rotated keys stay
  // listed with notAfter) must not hold the catalog back.
  const counts = (s: StoredCatalog) => !v.official || officialKeys.some((k) => k.keyId === s.keyId)
  const newer = await keepNewest(markKey(v), { keyId: v.keyId, serial: v.catalog.serial, bytes, sigBytes }, db, counts)
  return newer ? result(verifyCatalog(newer.bytes, newer.sigBytes, officialKeys), true) : result(v, false)
}

/**
 * A distribution repository's catalog, whose own fields say where it belongs: refused unless that is
 * `repository`, and every file it lists is one of that repository's releases.
 */
export async function settleDistCatalog(v: Verified, at: CatalogBytes, repository: string, keys: readonly TrustedKey[], db: Db = prisma): Promise<LoadedCatalog> {
  checkPlace(v.catalog, repository)
  const newer = await keepNewest(distMarkKey(v.keyId, repository), { keyId: v.keyId, serial: v.catalog.serial, ...at }, db)
  return { ...(newer ? result(verifyCatalog(newer.bytes, newer.sigBytes, keys), true) : result(v, false)), repository }
}

function checkPlace({ source, pluginId, plugins }: PluginCatalog, repository: string): void {
  const misplaced = (why: string) => new CatalogError('catalog_misplaced', `The catalog in ${repository} ${why}.`)
  if (source !== repository) throw misplaced(source ? `belongs to ${source}` : 'does not say where it belongs')
  if (pluginId === undefined || pluginId !== pluginIdOfRepository(repository)) throw misplaced(`is that of the plugin ${pluginId ?? '(none)'}`)
  if (plugins.length !== 1 || plugins[0].id !== pluginId) throw misplaced(`lists other plugins than ${pluginId}`)
  for (const release of plugins[0].releases) {
    if (!release.url.startsWith(`https://github.com/${repository}/releases/download/`)
      || release.url.slice(release.url.lastIndexOf('/') + 1) !== distArchiveName(pluginId, release.version)) {
      throw misplaced(`lists a file of version ${release.version} that is not in its releases`)
    }
  }
}

/** The file of a release that holds the plugin. */
export const distArchiveName = (pluginId: string, version: string) => `${pluginId}-${version}.tar.gz`

/**
 * An uploaded catalog. One that names a repository is that repository's, and one signed with the
 * private-catalog key has to name it: which one it is decides what an install from it needs.
 */
async function loadUploaded({ bytes, sigBytes }: CatalogBytes, officialKeys: readonly TrustedKey[], privateKeys: readonly TrustedKey[], db: Db): Promise<LoadedCatalog> {
  const v = verifyCatalog(bytes, sigBytes, [...officialKeys, ...privateKeys])
  const signedBy = (keys: readonly TrustedKey[]) => keys.some((k) => k.keyId === v.keyId)
  const { source } = v.catalog
  if (source === undefined && !signedBy(privateKeys)) return settleSerial(v, bytes, sigBytes, officialKeys, db)
  if (source === undefined || signedBy(officialKeys) || distRepositoryRefusal(source)) {
    throw new CatalogError('catalog_misplaced', `The catalog is not signed as one of ${source ?? 'a repository, and names none'}.`)
  }
  return settleDistCatalog(v, { bytes, sigBytes }, source, privateKeys, db)
}

async function download(fetcher: CatalogFetch, url: string, file: string): Promise<Buffer> {
  try {
    return (await fetcher(url, { kind: 'catalog' })).bytes
  } catch (e) {
    const code = e instanceof FetchRemoteError ? e.code : undefined
    // A FetchRemoteError's message is the platform's own (host, HTTP status, errno); any
    // other error is named by its code only.
    const why = e instanceof FetchRemoteError ? e.message : safeErrorCode(e)
    throw new CatalogError('catalog_unreachable', `The plugin catalog could not be downloaded (${file}): ${why}`, undefined, code)
  }
}

/** A catalog error is an answer (cached like a catalog); anything else, a database error, throws. */
async function downloadOfficial(url: string, deps: CatalogDeps, officialKeys: readonly TrustedKey[], db: Db): Promise<CatalogOutcome> {
  try {
    const fetcher = deps.fetch ?? fetchRemote
    const [bytes, sigBytes] = await Promise.all([download(fetcher, url, 'catalog.json'), download(fetcher, `${url}.sig`, 'catalog.json.sig')])
    return await settleSerial(verifyCatalog(bytes, sigBytes, officialKeys), bytes, sigBytes, officialKeys, db)
  } catch (e) {
    if (!(e instanceof CatalogError)) throw e
    const details = e.details?.length ? ` [${e.details.slice(0, 5).join('; ')}]` : ''
    console.warn(`[plugins] catalog not loaded: ${e.code}${e.fetchCode ? ` (${e.fetchCode})` : ''}: ${e.message}${details}`)
    return e
  }
}

/** The download in flight for `url`, or a new one that caches its answer, stamped with its start. */
function sharedDownload(url: string, deps: CatalogDeps, officialKeys: readonly TrustedKey[], db: Db): Promise<CatalogOutcome> {
  if (inflight?.url === url) return inflight.promise
  const gen = generation
  const at = now().getTime()
  const promise: Promise<CatalogOutcome> = downloadOfficial(url, deps, officialKeys, db)
    .then((out) => {
      if (gen === generation) cache = { at, url, result: out }
      return out
    })
    .finally(() => {
      if (inflight?.promise === promise) inflight = null
    })
  inflight = { url, promise }
  return promise
}

function refreshInBackground(url: string, deps: CatalogDeps, officialKeys: readonly TrustedKey[], db: Db): void {
  sharedDownload(url, deps, officialKeys, db).catch((e) => {
    console.warn(`[plugins] catalog refresh failed: ${safeErrorCode(e)}`)
  })
}

function answer(out: CatalogOutcome): LoadedCatalog {
  if (out instanceof CatalogError) throw out
  return out
}

export async function loadCatalog(source: CatalogSource, deps: CatalogDeps = {}): Promise<LoadedCatalog> {
  const officialKeys = deps.officialKeys ?? OFFICIAL_KEYS
  const db = deps.db ?? prisma
  if (source.source === 'upload') {
    return loadUploaded(source, officialKeys, deps.privateKeys ?? PRIVATE_CATALOG_KEYS, db)
  }

  const url = catalogUrl()
  if (deps.noCache) return answer(await downloadOfficial(url, deps, officialKeys, db))
  const held = cache && cache.url === url ? cache : null
  const age = held ? now().getTime() - held.at : Infinity
  if (held && age < CATALOG_CACHE_MS) {
    if (deps.staleOk && age >= CATALOG_REVALIDATE_MS) refreshInBackground(url, deps, officialKeys, db)
    return answer(held.result)
  }
  if (deps.staleOk && held?.result instanceof CatalogError) {
    refreshInBackground(url, deps, officialKeys, db)
    throw held.result
  }
  return answer(await sharedDownload(url, deps, officialKeys, db))
}

export function findCatalogPlugin(catalog: PluginCatalog, pluginId: string): PluginCatalog['plugins'][number] | null {
  return catalog.plugins.find((p) => p.id === pluginId) ?? null
}

/** The revocation reason of a version, or null. */
export function isRevoked(catalog: Pick<PluginCatalog, 'revoked'>, pluginId: string, version: string): string | null {
  return catalog.revoked.find((r) => r.id === pluginId && r.version === version)?.reason ?? null
}

/** The newest release this platform can run; never a revoked one. */
export function chooseRelease(
  entry: { id: string; releases: CatalogRelease[] },
  platformVersion: string,
  revoked: PluginCatalog['revoked'] = [],
): CatalogRelease | null {
  const candidates = entry.releases.filter(
    (r) =>
      satisfies(platformVersion, r.platform) &&
      r.permissions.every(isPluginPermission) &&
      !revoked.some((x) => x.id === entry.id && x.version === r.version),
  )
  if (!candidates.length) return null
  return candidates.reduce((best, r) =>
    compareVersions(parseVersion(r.version), parseVersion(best.version)) > 0 ? r : best,
  )
}
