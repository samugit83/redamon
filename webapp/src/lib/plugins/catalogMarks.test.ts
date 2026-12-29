/**
 * The highest serial seen is kept once per key and distribution repository: a replayed catalog never
 * wins, and one plugin's serial never hides another plugin's catalog or the official one.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))

import { PLUGIN, repositoryOf } from './__testing__/accessWorld'
import { buildCatalog } from './__testing__/catalogBuilder'
import { ECHO_REPOSITORY, startDistWorld, type DistWorld } from './__testing__/distWorld'
import { makeKeyPair, type TestKeyPair } from './__testing__/ed25519'
import { createFakePrisma, type FakePrisma } from './__testing__/fakePrisma'
import { CATALOG_STATE_KEY, clearCatalogCache, distMarkKey, loadCatalog } from './catalog'
import { setNowForTests } from './clock'
import { loadDistCatalog } from './distCatalog'

const NOW = new Date('2026-12-01T10:00:00Z')
let db: FakePrisma
let w: DistWorld
let official: TestKeyPair

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  setNowForTests(() => NOW)
  clearCatalogCache()
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  w = await startDistWorld(NOW)
  official = makeKeyPair('official-of-the-test')
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

const marks = () => Object.fromEntries(db.rows('pluginPlatformState').map((r) => [r.key, (r.value as { serial: number }).serial]))
const load = (repository = ECHO_REPOSITORY) => loadDistCatalog(repository, w.deps)

/** The second plugin's repository, with a catalog of its own. */
function publishExample(serial: number) {
  const repository = repositoryOf(PLUGIN)
  const { bytes, sigBytes } = buildCatalog({
    serial, key: w.signer, source: repository, pluginId: PLUGIN,
    releases: [{ pluginId: PLUGIN, version: '1.0.0', url: `https://github.com/${repository}/releases/download/v1.0.0/${PLUGIN}-1.0.0.tar.gz` }],
  })
  w.github.repositories[repository] = { private: false, files: { 'catalog.json': bytes, 'catalog.json.sig': sigBytes }, releases: [] }
  return repository
}

function loadOfficial(serial: number, key = official) {
  const { bytes, sigBytes } = buildCatalog({ serial, key, releases: [{ pluginId: 'echo', version: '1.0.0' }] })
  return loadCatalog({ source: 'official' }, {
    fetch: async (url) => ({ bytes: url.endsWith('.sig') ? sigBytes : bytes }), noCache: true,
    officialKeys: [{ keyId: official.keyId, publicKey: official.publicKeyRawB64, trust: 'sandboxed' }],
  })
}

describe('one repository', () => {
  it('an older catalog than the one seen is answered with the newer, and the mark stays', async () => {
    w.publish({ access: 'public', serial: 5, versions: [{}, { manifest: { version: '1.1.0' } }] })
    await load()
    w.publish({ access: 'public', serial: 4 })
    const replayed = await load()
    expect(replayed).toMatchObject({ serial: 5, warnings: ['replayed'], repository: ECHO_REPOSITORY })
    expect(replayed.catalog.plugins[0].releases.map((r) => r.version)).toEqual(['1.0.0', '1.1.0'])
    expect(marks()).toEqual({ [distMarkKey(w.signer.keyId, ECHO_REPOSITORY)]: 5 })
  })

  it('what was seen under a key says nothing about a catalog signed with another', async () => {
    const dev = makeKeyPair('dev-key')
    vi.stubEnv('PLUGINS_EXTRA_TRUSTED_KEYS', JSON.stringify([{ keyId: dev.keyId, publicKey: dev.publicKeyRawB64 }]))
    w.publish({ access: 'public', serial: 900, key: dev })
    await load()
    w.publish({ access: 'public', serial: 3 })
    expect(await load()).toMatchObject({ serial: 3, warnings: [] })
    expect(marks()).toEqual({ [distMarkKey(dev.keyId, ECHO_REPOSITORY)]: 900, [distMarkKey(w.signer.keyId, ECHO_REPOSITORY)]: 3 })
  })
})

describe('two repositories', () => {
  it("keep their own marks: a high serial of one doesn't hide the other", async () => {
    w.publish({ access: 'public', serial: 2 })
    const other = publishExample(700)
    expect(await load(other)).toMatchObject({ serial: 700, warnings: [] })
    expect(await load()).toMatchObject({ serial: 2, warnings: [] })
    expect(marks()).toEqual({ [distMarkKey(w.signer.keyId, other)]: 700, [distMarkKey(w.signer.keyId, ECHO_REPOSITORY)]: 2 })
  })
})

describe('the official catalog', () => {
  it('keeps the mark it always had, which no repository moves or is held back by', async () => {
    await loadOfficial(8)
    w.publish({ access: 'public', serial: 500 })
    await load()
    expect(await loadOfficial(9)).toMatchObject({ serial: 9, warnings: [] })
    w.publish({ access: 'public', serial: 501 })
    expect(await load()).toMatchObject({ serial: 501, warnings: [] })
    expect(marks()).toMatchObject({ [CATALOG_STATE_KEY]: 9 })
  })

  it("of a key the admin trusts keeps a mark apart from that key's repositories", async () => {
    const dev = makeKeyPair('dev-key')
    vi.stubEnv('PLUGINS_EXTRA_TRUSTED_KEYS', JSON.stringify([{ keyId: dev.keyId, publicKey: dev.publicKeyRawB64 }]))
    w.publish({ access: 'public', serial: 900, key: dev })
    await load()
    expect(await loadOfficial(2, dev)).toMatchObject({ serial: 2, warnings: ['extra_key'] })
  })
})
