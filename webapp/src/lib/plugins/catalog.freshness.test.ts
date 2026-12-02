/**
 * How fresh a catalog each reader gets (P3-9, R#26). No reader is handed a catalog downloaded more
 * than CATALOG_CACHE_MS (60 s) ago, so a revoked release leaves the Plugins page, reconcile and
 * lifecycle within 60 s of the catalog naming it. Between CATALOG_REVALIDATE_MS (30 s) and 60 s a
 * display reader (the page, the icons) gets the cached answer at once while ONE refresh runs; every
 * reader that meets an expired cache shares one download. The Gateway never reads the catalog: a
 * revocation recorded on the install row stops the next call, whatever the cache holds.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  fetch: null as unknown as (url: string) => Promise<{ bytes: Buffer; finalUrl: string }>,
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./fetchRemote', async (orig) => ({
  ...(await orig<typeof import('./fetchRemote')>()),
  fetchRemote: (url: string) => h.fetch(url),
}))
vi.mock('./catalog', async (orig) => {
  const real = await orig<typeof import('./catalog')>()
  return { ...real, loadCatalog: vi.fn(real.loadCatalog) }
})

import { createFakePrisma, type FakePrisma } from './__testing__/fakePrisma'
import { makeKeyPair, type TestKeyPair } from './__testing__/ed25519'
import { buildCatalog, type BuiltCatalog, type RevokedEntry } from './__testing__/catalogBuilder'
import { CALL_SECRET, answer as gatewayAnswer, gatewayRequest, seedWorld, token } from './__testing__/gatewayHarness'
import { setNowForTests } from './clock'
import { FetchRemoteError } from './fetchRemote'
import { CATALOG_CACHE_MS, CATALOG_REVALIDATE_MS, CatalogError, clearCatalogCache, loadCatalog } from './catalog'
import { buildPluginsPage } from './pageModel'
import { withGateway } from './gateway'

const T0 = new Date('2026-11-30T08:00:00Z').getTime()
let db: FakePrisma
let clock: number
let key: TestKeyPair
let served: BuiltCatalog | Error
let downloads: string[]
let gate: Promise<void> | null
let release: () => void

const at = (ms: number) => { clock = T0 + ms }

function catalogOf(serial: number, revoked: RevokedEntry[] = []): BuiltCatalog {
  return buildCatalog({ releases: [{ pluginId: 'echo', version: '1.0.0', permissions: ['session:read'] }], serial, key, revoked })
}

/** Holds every download until release() is called. */
function hold() {
  gate = new Promise<void>((r) => { release = r })
}

/** Lets a background refresh run to its end. */
async function settle() {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r))
}

const echoOf = async (manages = false) => (await buildPluginsPage(manages)).plugins.find((p) => p.id === 'echo')!
const serial = async (staleOk?: boolean) => (await loadCatalog({ source: 'official' }, { staleOk })).serial

beforeEach(() => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  key = makeKeyPair('dev-fresh')
  process.env.PLUGINS_EXTRA_TRUSTED_KEYS = JSON.stringify([{ keyId: key.keyId, publicKey: key.publicKeyRawB64 }])
  at(0)
  setNowForTests(() => new Date(clock))
  served = catalogOf(1)
  downloads = []
  gate = null
  h.fetch = async (url: string) => {
    downloads.push(url)
    if (gate) await gate
    if (served instanceof Error) throw served
    return { bytes: url.endsWith('.sig') ? served.sigBytes : served.bytes, finalUrl: url }
  }
  clearCatalogCache()
  vi.mocked(loadCatalog).mockClear()
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  setNowForTests(null)
  delete process.env.PLUGINS_EXTRA_TRUSTED_KEYS
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe('a revoked release leaves every reader within 60 s', () => {
  test('the Plugins page: offered at first, never offered once the revoking catalog is 60 s due', async () => {
    expect((await echoOf()).available?.version).toBe('1.0.0')
    served = catalogOf(2, [{ id: 'echo', version: '1.0.0', reason: 'a test revocation' }])
    for (const ms of [CATALOG_CACHE_MS, CATALOG_CACHE_MS + 1, CATALOG_CACHE_MS + 29_000]) {
      at(ms)
      const echo = await echoOf()
      expect(echo.available, `at ${ms} ms`).toBeNull()
      expect(echo.installBlocked).toMatch(/revoked: a test revocation/)
    }
  })

  test('inside the window the page may answer the cached catalog once, and the refresh it starts brings the revocation', async () => {
    await echoOf()
    served = catalogOf(2, [{ id: 'echo', version: '1.0.0', reason: 'a test revocation' }])
    at(CATALOG_REVALIDATE_MS + 15_000)
    expect((await echoOf()).available?.version).toBe('1.0.0')
    await settle()
    expect(downloads).toHaveLength(4)
    expect((await echoOf()).available).toBeNull()
    expect(downloads).toHaveLength(4)
  })

  test('reconcile and lifecycle (no staleOk) take the cached catalog under 60 s, then wait for a new one', async () => {
    expect(await serial()).toBe(1)
    served = catalogOf(2)
    at(CATALOG_CACHE_MS - 1)
    expect(await serial()).toBe(1)
    expect(downloads).toHaveLength(2)
    at(CATALOG_CACHE_MS)
    expect(await serial()).toBe(2)
    expect(downloads).toHaveLength(4)
  })

  test('a display reader past 60 s waits for the new catalog rather than answering the old one', async () => {
    await serial(true)
    served = catalogOf(2)
    at(CATALOG_CACHE_MS + 5_000)
    expect(await serial(true)).toBe(2)
  })
})

describe('stale-while-revalidate and one download at a time', () => {
  test('under 30 s nothing is downloaded again', async () => {
    await serial(true)
    at(CATALOG_REVALIDATE_MS - 1)
    await serial(true)
    await settle()
    expect(downloads).toHaveLength(2)
  })

  test('between 30 and 60 s concurrent display reads answer at once and start a single refresh', async () => {
    await serial(true)
    served = catalogOf(2)
    at(CATALOG_REVALIDATE_MS + 1)
    hold()
    expect(await Promise.all([serial(true), serial(true), serial(true)])).toEqual([1, 1, 1])
    expect(downloads).toHaveLength(4)
    // A reconcile in the same window takes the cached catalog too: it is under 60 s.
    expect(await serial()).toBe(1)
    release()
    await settle()
    expect(await serial(true)).toBe(2)
    expect(downloads).toHaveLength(4)
  })

  test('the page, its icons and reconcile meeting an expired cache share one download', async () => {
    await serial()
    served = catalogOf(2)
    at(CATALOG_CACHE_MS + 1)
    hold()
    const all = Promise.all([serial(true), serial(), serial(true), serial(), serial(true)])
    await settle()
    expect(downloads).toHaveLength(4)
    release()
    expect(await all).toEqual([2, 2, 2, 2, 2])
    expect(downloads).toHaveLength(4)
  })

  test('a cached failure is answered at once to a display reader past 60 s; reconcile waits for the refresh', async () => {
    served = new FetchRemoteError('network_error', 'The plugin download could not connect.', 'https://example.com/catalog.json')
    await expect(serial(true)).rejects.toMatchObject({ code: 'catalog_unreachable' })
    served = catalogOf(3)
    at(CATALOG_CACHE_MS + 1)
    hold()
    const err = await serial(true).catch((e) => e)
    expect(err).toBeInstanceOf(CatalogError)
    expect((err as CatalogError).code).toBe('catalog_unreachable')
    let reconciled: number | null = null
    const reconcile = serial().then((s) => { reconciled = s })
    await settle()
    expect(reconciled).toBeNull()
    release()
    await reconcile
    expect(reconciled).toBe(3)
    expect(downloads).toHaveLength(4)
  })

  test('a download in flight when the cache is cleared does not write its answer', async () => {
    hold()
    const first = serial()
    await settle()
    clearCatalogCache()
    release()
    expect(await first).toBe(1)
    served = catalogOf(2)
    expect(await serial()).toBe(2)
    expect(downloads).toHaveLength(4)
  })

  test('a refresh that fails on the database is logged, never an unhandled rejection', async () => {
    const warn = vi.mocked(console.warn)
    await serial(true)
    served = catalogOf(2)
    at(CATALOG_REVALIDATE_MS + 1)
    const real = db.$transaction
    db.$transaction = (async () => { throw Object.assign(new Error('connection lost'), { code: 'P1001' }) }) as typeof db.$transaction
    expect(await serial(true)).toBe(1)
    await settle()
    expect(warn.mock.calls.some((c) => String(c[0]).includes('catalog refresh failed: P1001'))).toBe(true)
    db.$transaction = real
    expect(await serial(true)).toBe(1)
    await settle()
    expect(await serial(true)).toBe(2)
  })
})

describe('the Gateway never reads the catalog', () => {
  beforeEach(() => {
    vi.stubEnv('PLUGIN_CALL_TOKEN_SECRET', CALL_SECRET)
    vi.stubEnv('AUTH_SECRET', 'a'.repeat(64))
  })

  test('a revocation recorded on the install row stops the next call at once, while the cached catalog still offers the version', async () => {
    seedWorld(db)
    expect((await echoOf()).available?.version).toBe('1.0.0')
    vi.mocked(loadCatalog).mockClear()
    const ok = vi.fn(async () => ({ ok: true }))
    const t = await token()
    const call = async () => gatewayAnswer(await withGateway(gatewayRequest('x', {}, { token: t }), { op: 'x' }, ok))

    expect((await call()).status).toBe(200)
    await db.pluginInstall.update({ where: { pluginId: 'echo' }, data: { revokedReason: 'a test revocation' } })
    const refused = await call()
    expect(refused.status).toBe(403)
    expect(refused.body.code).toBe('plugin_unavailable')
    expect(ok).toHaveBeenCalledTimes(1)
    expect(loadCatalog).not.toHaveBeenCalled()
    expect(downloads).toHaveLength(2)
  })
})
