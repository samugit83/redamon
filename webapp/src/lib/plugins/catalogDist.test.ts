/**
 * The catalog of a Sandboxed plugin's own distribution repository: which key may sign it, which
 * repository and plugin it may speak for, and that public or private is what the download shows. A
 * signature covers bytes, not places, so every check of a place is against where the bytes came from.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))

import { OTHER, PLUGIN, repositoryOf } from './__testing__/accessWorld'
import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld, type PublishEcho } from './__testing__/distWorld'
import { makeKeyPair } from './__testing__/ed25519'
import { createFakePrisma, type FakePrisma } from './__testing__/fakePrisma'
import { storeAccessKey } from './access/pasteKey'
import { CatalogError, clearCatalogCache, loadCatalog } from './catalog'
import { setNowForTests } from './clock'
import { accessProblem, loadDistCatalog, recentDistCatalog, forgetRecentCatalogs } from './distCatalog'
import { DistRepoError } from './distRepo'
import { OFFICIAL_KEYS, type TrustedKey } from './keyring'
import { originOf } from './pluginSource'

const NOW = new Date('2026-12-01T10:00:00Z')
const ADMIN = { actorId: 'admin-1', onBehalfOfUserId: null, actorEmail: 'admin@example.com' }

let db: FakePrisma
let w: DistWorld
let clock: Date

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  clock = NOW
  setNowForTests(() => clock)
  clearCatalogCache()
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  w = await startDistWorld(NOW)
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

/** Stores a key that opens the plugin's repository, as pasting it does. */
async function storeKey(name = 'a', ...ids: string[]) {
  const { key } = w.issue(name, END, ...(ids.length ? ids : [ECHO]))
  return (await storeAccessKey({ accessKey: key, actor: ADMIN }, w.github.deps)).accessKeyId
}
const load = (repository = ECHO_REPOSITORY) => loadDistCatalog(repository, w.deps)
const refusal = (loading: Promise<unknown>) =>
  loading.then(() => { throw new Error('it was accepted') }, (e: unknown) => e as CatalogError)

/** As the plugin repository's own catalog, whose official key this world replaces. */
async function withOfficialKey<T>(pair: ReturnType<typeof makeKeyPair>, run: () => Promise<T>): Promise<T> {
  const ring = OFFICIAL_KEYS as TrustedKey[]
  const key: TrustedKey = { keyId: pair.keyId, publicKey: pair.publicKeyRawB64, trust: 'sandboxed' }
  ring.push(key)
  try {
    return await run()
  } finally {
    ring.splice(ring.indexOf(key), 1)
  }
}

describe('a catalog that is accepted', () => {
  it('of a private repository, read with the stored key', async () => {
    w.publish()
    const accessKeyId = await storeKey()
    const loaded = await load()
    expect(loaded).toMatchObject({ repository: ECHO_REPOSITORY, keyId: w.signer.keyId, serial: 1, warnings: [], key: { id: accessKeyId } })
    expect(loaded.catalog.plugins[0]).toMatchObject({ id: ECHO, runtime: 'sandboxed', access: 'private' })
  })

  it('of a public repository, read with no key', async () => {
    w.publish({ access: 'public' })
    expect(await load()).toMatchObject({ repository: ECHO_REPOSITORY, key: null })
    expect(w.github.requests.every((r) => r.headers.authorization === undefined)).toBe(true)
  })

  it('signed with a key the admin trusts, and says so', async () => {
    const dev = makeKeyPair('dev-key')
    vi.stubEnv('PLUGINS_EXTRA_TRUSTED_KEYS', JSON.stringify([{ keyId: dev.keyId, publicKey: dev.publicKeyRawB64 }]))
    w.publish({ access: 'public', key: dev })
    expect(await load()).toMatchObject({ official: false, warnings: ['extra_key'] })
  })
})

describe('a key signs only its own type', () => {
  it('the private-catalog key listing a Core plugin: the whole catalog is refused', async () => {
    w.publish({ access: 'public', runtime: 'core' })
    expect(await refusal(load())).toMatchObject({ name: 'CatalogError', code: 'schema_invalid' })
    expect(db.rows('pluginPlatformState')).toEqual([])
  })

  it("a Core key's catalog, whatever it lists, is told apart from one nobody trusts", async () => {
    w.publish({ access: 'public', key: w.coreSigner })
    expect(await refusal(load())).toMatchObject({ code: 'core_catalog' })
    w.publish({ access: 'public', key: makeKeyPair('stranger') })
    expect(await refusal(load())).toMatchObject({ code: 'unknown_key' })
  })

  it('an official key, which signs one catalog only', async () => {
    const official = makeKeyPair('official-of-the-test')
    w.publish({ access: 'public', key: official })
    await withOfficialKey(official, async () => {
      expect(await refusal(load())).toMatchObject({ code: 'unknown_key' })
    })
  })

  it("the private-catalog key's name over another key's signature", async () => {
    w.publish({ access: 'public', key: makeKeyPair('stranger'), claimKeyId: w.signer.keyId })
    expect(await refusal(load())).toMatchObject({ code: 'signature_invalid' })
  })
})

describe('a genuine catalog in the wrong place', () => {
  it.each<[string, PublishEcho]>([
    ['another repository', { source: repositoryOf(OTHER) }],
    ['no repository', { source: undefined }],
    ['another plugin', { pluginId: OTHER }],
    ['no plugin', { pluginId: undefined }],
    ['a file of another repository', { versions: [{ release: { url: `https://github.com/${repositoryOf(OTHER)}/releases/download/v1.0.0/echo-1.0.0.tar.gz` } }] }],
    ['a file on another host', { versions: [{ release: { url: `https://example.com/${ECHO_REPOSITORY}/releases/download/v1.0.0/echo-1.0.0.tar.gz` } }] }],
    ['a file with another name', { versions: [{ release: { url: `https://github.com/${ECHO_REPOSITORY}/releases/download/v1.0.0/other-1.0.0.tar.gz` } }] }],
  ])('naming %s', async (_what, options) => {
    w.publish({ access: 'public', ...options })
    expect(await refusal(load())).toMatchObject({ code: 'catalog_misplaced' })
    expect(db.rows('pluginPlatformState')).toEqual([])
  })

  it('one of an owner that is not on the list is refused, and that owner is never asked', async () => {
    w.publish({ access: 'public', source: 'someone/redamon-dist-echo' })
    expect(await refusal(load())).toMatchObject({ code: 'catalog_misplaced' })
    w.github.requests.length = 0
    await expect(load('someone/redamon-dist-echo')).rejects.toThrow(/not a distribution repository/)
    expect(w.github.requests).toEqual([])
  })

  it("copied whole into another plugin's repository", async () => {
    w.publish({ access: 'public', repository: repositoryOf(PLUGIN) })
    expect(await refusal(load(repositoryOf(PLUGIN)))).toMatchObject({ code: 'catalog_misplaced', message: expect.stringContaining(ECHO_REPOSITORY) })
  })

  it('served as the plugin catalog, by a key the admin trusts', async () => {
    const dev = makeKeyPair('dev-key')
    vi.stubEnv('PLUGINS_EXTRA_TRUSTED_KEYS', JSON.stringify([{ keyId: dev.keyId, publicKey: dev.publicKeyRawB64 }]))
    const { bytes, sigBytes } = w.catalog({ key: dev })
    const served = async (url: string) => ({ bytes: url.endsWith('.sig') ? sigBytes : bytes })
    expect(await refusal(loadCatalog({ source: 'official' }, { fetch: served, noCache: true }))).toMatchObject({ code: 'catalog_misplaced' })
  })

  it('served as the plugin catalog, signed with the private-catalog key', async () => {
    const { bytes, sigBytes } = w.catalog()
    const served = async (url: string) => ({ bytes: url.endsWith('.sig') ? sigBytes : bytes })
    expect(await refusal(loadCatalog({ source: 'official' }, { fetch: served, noCache: true }))).toMatchObject({ code: 'unknown_key' })
  })
})

describe('public or private is what the download shows', () => {
  it.each([
    ['private', false, /calls this plugin private, but .* open to everyone/],
    ['public', true, /calls this plugin public, but .* needs an access key/],
  ] as const)('a catalog that says %s of a repository where that is untrue', async (access, closed, message) => {
    w.publish({ access, closed })
    await storeKey()
    expect(await accessProblem(ECHO_REPOSITORY, access, w.github.deps)).toMatch(message)
    await expect(originOf(await load(), w.deps)).rejects.toMatchObject({ code: 'access_mismatch', status: 409 })
  })

  it.each([['private', true], ['public', false]] as const)('%s, and it is', async (access, closed) => {
    w.publish({ access, closed })
    expect(await accessProblem(ECHO_REPOSITORY, access, w.github.deps)).toBeNull()
  })
})

describe('which stored key reads it', () => {
  it('none is stored for a private one: the answer says a key is needed', async () => {
    w.publish()
    await expect(load()).rejects.toMatchObject({ name: 'DistRepoError', code: 'needs_key' })
  })

  it('a key that ended gives way to one that works', async () => {
    w.publish()
    // Pasted for another plugin, or the second one would have replaced it.
    const works = await storeKey('works', OTHER, ECHO)
    clock = new Date(NOW.getTime() + 1000)
    const { key, token } = w.issue('ends', END, ECHO)
    await storeAccessKey({ accessKey: key, actor: ADMIN }, w.github.deps)
    delete w.github.tokens[token]
    expect((await load()).key).toMatchObject({ id: works })
  })

  it('every one ended: access_ended, never "unreachable"', async () => {
    w.publish()
    await storeKey()
    w.github.tokens = {}
    await expect(load()).rejects.toMatchObject({ name: 'DistRepoError', code: 'access_ended' })
  })

  it('without the network another key is not tried: that says nothing about the first', async () => {
    w.publish()
    await storeKey('one', OTHER, ECHO)
    await storeKey('two', ECHO)
    expect(db.rows('pluginAccessKey')).toHaveLength(2)
    w.github.requests.length = 0
    w.github.outage = { status: 500 }
    await expect(load()).rejects.toMatchObject({ code: 'unknown', reason: 'http_500' })
    expect(new Set(w.github.requests.map((r) => r.headers.authorization)).size).toBe(1)
  })
})

describe('the answer a reader that only shows it gets', () => {
  it('is kept for as long as that reader allows, a failure included, until a key is stored', async () => {
    w.publish()
    const recent = () => recentDistCatalog(ECHO_REPOSITORY, 60_000, w.deps)
    expect(await recent()).toBeInstanceOf(DistRepoError)
    await storeKey()
    expect(await recent()).toBeInstanceOf(DistRepoError)
    forgetRecentCatalogs([ECHO_REPOSITORY])
    expect(await recent()).toMatchObject({ serial: 1 })
    w.publish({ serial: 2 })
    clock = new Date(NOW.getTime() + 59_000)
    expect(await recent()).toMatchObject({ serial: 1 })
    clock = new Date(NOW.getTime() + 60_000)
    expect(await recent()).toMatchObject({ serial: 2 })
  })

  it('is not kept when a key was stored while it was on its way', async () => {
    w.publish()
    const asked = recentDistCatalog(ECHO_REPOSITORY, 60_000, w.deps)
    await storeKey()
    forgetRecentCatalogs([ECHO_REPOSITORY])
    await asked
    w.publish({ serial: 2 })
    expect(await recentDistCatalog(ECHO_REPOSITORY, 60_000, w.deps)).toMatchObject({ serial: 2 })
  })

  it('from a time to come, written while the clock was wrong, is not used', async () => {
    w.publish({ access: 'public' })
    clock = new Date(NOW.getTime() + 86_400_000)
    await recentDistCatalog(ECHO_REPOSITORY, 3_600_000, w.deps)
    w.publish({ access: 'public', serial: 2 })
    clock = NOW
    expect(await recentDistCatalog(ECHO_REPOSITORY, 3_600_000, w.deps)).toMatchObject({ serial: 2 })
  })
})

it('the renewal text of the catalog reaches the installs from that repository, of both types', async () => {
  const other = repositoryOf(OTHER)
  db.seed('pluginInstall', [
    { pluginId: ECHO, status: 'ready', source: ECHO_REPOSITORY, access: 'private' },
    { pluginId: OTHER, status: 'ready', source: other, access: 'private' },
  ])
  w.publish({ access: 'public', accessHelp: 'mailto:keys@example.com' })
  await load()
  expect(db.rows('pluginInstall').map((r) => r.accessHelp ?? null)).toEqual(['mailto:keys@example.com', null])
})
