import { CORE_KEYS } from '@/lib/corePlugins/coreKeyring'
import { recordAccessHelp } from './access/accessCheck'
import { pluginIdOfRepository } from './access/accessKey'
import type { StoredKey } from './access/keyStore'
import { readWithStoredKey } from './access/storedKeys'
import { CatalogError, settleDistCatalog, verifyCatalog, type CatalogBytes, type LoadedCatalog, type Verified } from './catalog'
import { now } from './clock'
import { DistRepoError, downloadReleaseFile, readDistCatalog, tokenNeeded } from './distRepo'
import type { FetchDeps } from './fetchRemote'
import { PRIVATE_CATALOG_KEYS, findTrustedKey, type TrustedKey } from './keyring'

/**
 * The catalog and the files of a Sandboxed plugin that has a distribution repository of its own.
 * Signed with the private-catalog key or one of the admin's, never with an official one, and refused
 * unless it says that it belongs to the repository it was read from.
 */
export interface DistDeps extends FetchDeps {
  privateKeys?: readonly TrustedKey[]
  coreKeys?: readonly TrustedKey[]
}

export interface LoadedDistCatalog extends LoadedCatalog {
  repository: string
  /** The stored key that opened the repository; null when none was needed. */
  key: StoredKey | null
}

/** Checks a catalog that was read from `repository`, and keeps what it says about renewing the access. */
export async function acceptDistCatalog(repository: string, at: CatalogBytes, deps: DistDeps = {}): Promise<LoadedCatalog> {
  const keys = deps.privateKeys ?? PRIVATE_CATALOG_KEYS
  let verified: Verified
  try {
    verified = verifyCatalog(at.bytes, at.sigBytes, keys)
  } catch (e) {
    if (e instanceof CatalogError && e.code === 'unknown_key' && isCoreSigned(at.sigBytes, deps.coreKeys ?? CORE_KEYS)) {
      throw new CatalogError('core_catalog', `${pluginIdOfRepository(repository)} is a Core plugin.`)
    }
    throw e
  }
  const loaded = await settleDistCatalog(verified, at, repository, keys)
  await recordAccessHelp(repository, loaded.catalog.plugins[0].accessHelp ?? null)
  return loaded
}

/** By the key it names: whose catalog this claims to be decides only which refusal is given. */
function isCoreSigned(sigBytes: Buffer, coreKeys: readonly TrustedKey[]): boolean {
  const { keyId } = JSON.parse(sigBytes.toString('utf8')) as { keyId: string }
  return coreKeys.length > 0 && findTrustedKey(keyId, coreKeys) !== null
}

export async function loadDistCatalog(repository: string, deps: DistDeps = {}): Promise<LoadedDistCatalog> {
  const { value, key } = await readWithStoredKey(repository, (credential) => readDistCatalog(repository, credential, deps))
  return { ...(await acceptDistCatalog(repository, value, deps)), repository, key }
}

export type DistFailure = CatalogError | DistRepoError
const isFailure = (e: unknown): e is DistFailure => e instanceof CatalogError || e instanceof DistRepoError

// On globalThis, because Next.js loads this module once per bundle.
const CACHE = Symbol.for('redamon.plugins.dist-catalogs')
interface Cache {
  held: Map<string, { at: number; result: LoadedDistCatalog | DistFailure }>
  /** How often something in it was forgotten. */
  forgotten: number
}
const cache = ((globalThis as unknown as Record<symbol, Cache | undefined>)[CACHE] ??= { held: new Map(), forgotten: 0 })

/** The answer of up to `maxAgeMs` ago, a failure included, for a reader that only shows it or looks for a revocation. */
export async function recentDistCatalog(repository: string, maxAgeMs: number, deps: DistDeps = {}): Promise<LoadedDistCatalog | DistFailure> {
  const at = now().getTime()
  const held = cache.held.get(repository)
  if (held && at >= held.at && at - held.at < maxAgeMs) return held.result
  const { forgotten } = cache
  let result: LoadedDistCatalog | DistFailure
  try {
    result = await loadDistCatalog(repository, deps)
  } catch (e) {
    if (!isFailure(e)) throw e
    result = e
  }
  // An answer that was asked for before a key was stored is not the one to keep.
  if (cache.forgotten === forgotten) cache.held.set(repository, { at, result })
  return result
}

/** After a key was stored: what the repository answered without it says nothing any more. */
export function forgetRecentCatalogs(repositories: readonly string[]): void {
  cache.forgotten++
  for (const repository of repositories) cache.held.delete(repository)
}

/** Whether a plugin is private is what the download shows; why a catalog that says otherwise is refused, or null. */
export async function accessProblem(repository: string, declared: 'public' | 'private', deps: FetchDeps = {}): Promise<string | null> {
  const closed = await tokenNeeded(repository, deps)
  if (closed === (declared === 'private')) return null
  return closed
    ? `The catalog calls this plugin public, but ${repository} needs an access key.`
    : `The catalog calls this plugin private, but ${repository} is open to everyone.`
}

/**
 * A release's archive, by the name that the catalog's URL gives it. The URL itself is never asked: that
 * request would need the access key on a host that is never given it.
 */
export async function fetchDistArchive(repository: string, url: string, deps: DistDeps = {}): Promise<Buffer> {
  const name = url.slice(url.lastIndexOf('/') + 1)
  const { value } = await readWithStoredKey(repository, (credential) => downloadReleaseFile(repository, name, credential, {}, deps))
  if (value === null) throw new DistRepoError('not_found', repository, name)
  return value
}
