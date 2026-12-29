/**
 * The webapp and the updater give the same answer on every signed, tampered and malformed package of
 * tests/fixtures/core_verify_vectors/ (its other reader: services/core_updater/tests/test_verify_vectors.py).
 *
 * @vitest-environment node
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { readArchive } from '@/lib/plugins/archive'
import { setNowForTests } from '@/lib/plugins/clock'
import * as caps from './caps'
import { CorePackageError, verifyCoreCatalog, verifyCorePackage } from './coreCatalog'
import { coreDevKeys } from './devKeys'

const ROOT = path.resolve(__dirname, '../../../..')
const read = (file: string) => readFileSync(path.join(ROOT, file), 'utf8')
const vectors = JSON.parse(read('tests/fixtures/core_verify_vectors/vectors.json'))
const fixtureKeys = JSON.parse(read('tests/fixtures/core_keys/fixture_keys.json')).keys
const bytes = (b64: string) => Buffer.from(b64, 'base64')
const named = <T extends { name: string }>(cases: T[]): [string, T][] => cases.map((c) => [c.name, c])

interface ArchiveCase { name: string; id: string; archive: string; files: Record<string, string> | null; dirs: string[] }
interface CatalogCase {
  name: string; catalog: string; signature: string; keys: { keyId: string; publicKey: string; notAfter?: string }[]
  accepted: { keyId: string; pluginId: string; source: string; serial: number } | null
}
interface PackageCase { name: string; catalog: string; signature: string; archive: string; version: string; redamon: string; coreHooks: string; archiveSha256: string | null }
interface DevKeyCase { name: string; value: string; keys: string[]; problems: string[] }

beforeEach(() => setNowForTests(() => new Date(vectors.now)))
afterEach(() => setNowForTests(null))

describe('an archive', () => {
  it.each(named<ArchiveCase>(vectors.archives))('%s', (_name, { id, archive, files, dirs }) => {
    const open = () => readArchive(bytes(archive), { pluginId: id, maxBytes: 1_000_000 })
    if (files === null) return void expect(open).toThrow(expect.objectContaining({ name: 'ArchiveError' }))
    const got = open()
    expect(Object.fromEntries(got.files.map((f) => [f.path, createHash('sha256').update(f.bytes).digest('hex')]))).toEqual(files)
    expect(got.dirs.sort()).toEqual(dirs)
  })
})

describe('a catalog', () => {
  it.each(named<CatalogCase>(vectors.catalogs))('%s', (_name, { catalog, signature, keys, accepted }) => {
    const verify = () => verifyCoreCatalog(bytes(catalog), bytes(signature), keys.map((k) => ({ ...k, trust: 'core' as const })))
    if (accepted === null) return void expect(verify).toThrow(CorePackageError)
    const { keyId, catalog: got } = verify()
    expect({ keyId, pluginId: got.pluginId, source: got.source, serial: got.serial }).toEqual(accepted)
  })
})

describe('a package', () => {
  const core = fixtureKeys.find((k: { use: string }) => k.use === 'core')

  it.each(named<PackageCase>(vectors.packages))('%s', (_name, { catalog, signature, archive, version, archiveSha256, ...running }) => {
    // The catalog itself is a good one in every case: what is refused is the package.
    const verified = verifyCoreCatalog(bytes(catalog), bytes(signature), [{ ...core, trust: 'core' }])
    const verify = () => verifyCorePackage(verified.catalog, version, bytes(archive), running)
    if (archiveSha256 === null) return void expect(verify).toThrow(CorePackageError)
    expect(verify()).toMatchObject({ archiveSha256, manifest: { id: verified.catalog.pluginId, version } })
  })
})

describe('REDAMON_CORE_DEV_KEYS', () => {
  it.each(named<DevKeyCase>(vectors.devKeys))('%s', (_name, { value, keys, problems }) => {
    const got = coreDevKeys(value)
    expect({ keys: got.keys.map((k) => k.keyId), problems: got.problems }).toEqual({ keys, problems })
  })
})

describe('the caps', () => {
  it('are the same numbers in both copies', () => {
    const python = Object.fromEntries([...read('services/core_updater/core_updater/caps.py').matchAll(/^([A-Z_]+) = ([\d_* ]+)$/gm)]
      .map(([, name, value]) => [name, value.replaceAll('_', '').split('*').reduce((n, factor) => n * Number(factor), 1)]))
    expect(python).toEqual({ ...caps })
  })
})
