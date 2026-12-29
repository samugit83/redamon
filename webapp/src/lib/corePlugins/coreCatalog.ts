import { createHash } from 'node:crypto'
import { satisfies } from '@/lib/semver'
import { CatalogError, verifySignature } from '@/lib/plugins/catalog'
import { ArchiveError, readArchive } from '@/lib/plugins/archive'
import type { TrustedKey } from '@/lib/plugins/keyring'
import { ARCHIVE_MAX_BYTES, ARCHIVE_MAX_ENTRIES, ARCHIVE_MAX_UNPACKED_BYTES, CATALOG_MAX_BYTES } from './caps'
import { CORE_KEYRING_NOT_SET, CORE_KEYS } from './coreKeyring'
import { parseCoreCatalog, type CoreCatalog, type CoreCatalogRelease } from './schemas/coreCatalog'
import { parseCoreManifest, type CoreManifest } from './schemas/coreManifest'

/**
 * The webapp's check of a Core plugin's signed catalog and of the archive it names. It decides what
 * the Plugins page offers and stages; the updater (services/core_updater/core_updater/verify.py)
 * checks the same bytes again and trusts none of this. Both run tests/fixtures/core_verify_vectors/.
 */
export type CorePackageErrorCode =
  | 'keyring_not_set'
  | 'signature_invalid'
  | 'unknown_key'
  | 'catalog_invalid'
  | 'no_such_version'
  | 'revoked'
  | 'incompatible'
  | 'archive_invalid'
  | 'manifest_invalid'

export class CorePackageError extends Error {
  constructor(
    readonly code: CorePackageErrorCode,
    message: string,
    readonly details?: string[],
  ) {
    super(message)
    this.name = 'CorePackageError'
  }
}

export interface VerifiedCoreCatalog {
  catalog: CoreCatalog
  keyId: string
}

/** What the package must support. */
export interface RunningVersions {
  redamon: string
  coreHooks: string
}

export interface VerifiedCorePackage {
  manifest: CoreManifest
  archiveSha256: string
}

const MANIFEST = 'core-plugin.json'
// The build record's rule for a name (core_hooks/_runtime/record.py): one outside it has no tree hash.
const PATH_RE = /^[!-[\]-~]+$/
// Fatal, and a byte order mark stays: Python's reader refuses both, and the two must agree.
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

function json(bytes: Uint8Array, code: CorePackageErrorCode, what: string): unknown {
  try {
    return JSON.parse(utf8.decode(bytes))
  } catch {
    throw new CorePackageError(code, `${what} is not valid JSON.`)
  }
}

export function verifyCoreCatalog(bytes: Buffer, sigBytes: Buffer, keys: readonly TrustedKey[] = CORE_KEYS): VerifiedCoreCatalog {
  if (bytes.length > CATALOG_MAX_BYTES) throw new CorePackageError('catalog_invalid', 'The catalog is too large.')
  if (keys.length === 0) throw new CorePackageError('keyring_not_set', `${CORE_KEYRING_NOT_SET}.`)
  let keyId: string
  try {
    keyId = verifySignature(bytes, sigBytes, keys).keyId
  } catch (e) {
    if (!(e instanceof CatalogError)) throw e
    throw new CorePackageError(e.code === 'unknown_key' ? 'unknown_key' : 'signature_invalid', e.message)
  }
  // The schema says that every entry is a Core plugin: a Core key signs nothing else.
  const parsed = parseCoreCatalog(json(bytes, 'catalog_invalid', 'The signed catalog'))
  if (!parsed.ok) throw new CorePackageError('catalog_invalid', 'The signed catalog does not match its schema.', parsed.errors)
  return { catalog: parsed.value, keyId }
}

/** Why this version cannot be installed here, or its entry. Asked before anything is downloaded. */
export function coreRelease(catalog: CoreCatalog, version: string, running: RunningVersions): CoreCatalogRelease {
  const release = catalog.plugins[0].releases.find((r) => r.version === version)
  if (!release) throw new CorePackageError('no_such_version', `The catalog lists no version ${version}.`)
  const revoked = catalog.revoked.find((r) => r.version === version)
  if (revoked) throw new CorePackageError('revoked', `Version ${version} was revoked: ${revoked.reason}`)
  for (const [range, runs, what] of [
    [release.coreHooks, running.coreHooks, 'plugin interface'],
    [release.redamon, running.redamon, 'RedAmon'],
  ]) {
    if (!satisfies(runs, range)) {
      throw new CorePackageError('incompatible', `Version ${version} supports ${what} ${range}, and this is ${runs}.`)
    }
  }
  return release
}

export function verifyCorePackage(catalog: CoreCatalog, version: string, archive: Buffer, running: RunningVersions): VerifiedCorePackage {
  const release = coreRelease(catalog, version, running)
  const bad = (message: string, details?: string[]) => new CorePackageError('archive_invalid', message, details)
  if (archive.length > ARCHIVE_MAX_BYTES || archive.length !== release.size) throw bad('The archive has not the size the catalog signs.')
  const archiveSha256 = createHash('sha256').update(archive).digest('hex')
  if (archiveSha256 !== release.sha256) throw bad('The archive is not the one the catalog signs.')

  const read = (() => {
    try {
      return readArchive(archive, { pluginId: catalog.pluginId, maxBytes: ARCHIVE_MAX_UNPACKED_BYTES, maxEntries: ARCHIVE_MAX_ENTRIES })
    } catch (e) {
      throw e instanceof ArchiveError ? bad(`The archive is refused: ${e.message}.`) : e
    }
  })()
  const files = new Map(read.files.map((f) => [f.path, f.bytes]))
  for (const path of [...files.keys(), ...read.dirs]) {
    if (!path.split('/').every((part) => PATH_RE.test(part))) {
      throw bad(`"${path}" holds a character a plugin's file names may not have.`)
    }
  }
  return { manifest: checkManifest(files, catalog.pluginId, release), archiveSha256 }
}

function checkManifest(files: ReadonlyMap<string, Buffer>, pluginId: string, release: CoreCatalogRelease): CoreManifest {
  const bad = (message: string, details?: string[]) => new CorePackageError('manifest_invalid', message, details)
  const bytes = files.get(MANIFEST)
  if (!bytes) throw bad(`The archive has no ${MANIFEST}.`)
  const parsed = parseCoreManifest(json(bytes, 'manifest_invalid', MANIFEST))
  if (!parsed.ok) throw bad(`${MANIFEST} does not match its schema.`, parsed.errors)
  const m = parsed.value
  for (const [field, signed] of Object.entries({
    id: pluginId, version: release.version, coreHooks: release.coreHooks, redamon: release.redamon,
  })) {
    if (m[field as keyof CoreManifest] !== signed) throw bad(`${field} in ${MANIFEST} is not what the catalog signs.`)
  }

  const folders = new Set([...files.keys()].flatMap((path) => {
    const parts = path.split('/')
    return parts.slice(1).map((_, i) => parts.slice(0, i + 1).join('/'))
  }))
  const named = (path: string | undefined) => (path === undefined ? [] : [path])
  for (const folder of [...Object.values(m.services ?? {}), ...named(m.webapp), ...named(m.docs?.path), ...(m.images ?? [])]) {
    if (!folders.has(folder)) throw bad(`${MANIFEST} names the folder ${folder}, which is not in the archive.`)
  }
  const pages = m.docs ? [m.docs.home, ...named(m.docs.gettingStarted)].map((page) => `${m.docs!.path}/${page}.md`) : []
  for (const file of [...named(m.compose), ...(m.executables ?? []), ...Object.values(m.generatorInputs ?? {}), ...pages]) {
    if (!files.has(file)) throw bad(`${MANIFEST} names the file ${file}, which is not in the archive.`)
  }
  return m
}
