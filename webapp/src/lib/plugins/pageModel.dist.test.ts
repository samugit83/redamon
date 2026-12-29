/**
 * The Plugins page model with private plugins: whoever manages plugins sees each one a stored key
 * opens, with its two badges and where it comes from; nobody else learns that it exists before it is
 * installed. A catalog speaks only for the plugins that come from its own place.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { FetchDeps } from './fetchRemote'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown>, net: {} as Record<string, unknown>, official: [] as unknown[], officialError: null as Error | null }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./catalog', async (orig) => ({
  ...(await orig<typeof import('./catalog')>()),
  loadCatalog: async () => {
    if (h.officialError) throw h.officialError
    return { catalog: { catalogVersion: 1, serial: 1, plugins: h.official, revoked: [] }, keyId: 'k', official: true, serial: 1, warnings: [] }
  },
}))
vi.mock('./fetchRemote', async (orig) => {
  const real = await orig<typeof import('./fetchRemote')>()
  return { ...real, fetchRemote: (url: string, opts: Parameters<typeof real.fetchRemote>[1], deps: FetchDeps = {}) => real.fetchRemote(url, opts, { ...h.net, ...deps }) }
})

import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld } from './__testing__/distWorld'
import { createFakePrisma, type FakePrisma, type Row } from './__testing__/fakePrisma'
import { storeAccessKey } from './access/pasteKey'
import { CatalogError } from './catalog'
import { setNowForTests } from './clock'
import { buildPluginsPage } from './pageModel'

const NOW = new Date('2026-12-01T10:00:00Z')
let db: FakePrisma
let w: DistWorld

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.official = []
  h.officialError = null
  setNowForTests(() => NOW)
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  w = await startDistWorld(NOW)
  h.net = w.github.deps as Record<string, unknown>
})
afterEach(async () => {
  setNowForTests(null)
  vi.restoreAllMocks()
  await w.close()
})

const paste = (...ids: string[]) =>
  storeAccessKey({ accessKey: w.issue('a', END, ...ids).key, actor: { actorId: 'admin-1', onBehalfOfUserId: null, actorEmail: null } as never }, w.github.deps)
const listed = { id: ECHO, displayName: 'Echo (official)', description: 'The official one.', runtime: 'sandboxed', access: 'public', releases: [{ version: '3.0.0', platform: '>=1.0.0 <2.0.0', dataVersion: 1, url: 'https://github.com/o/r/a.tar.gz', sha256: 'b'.repeat(64), permissions: [] }] }
const installed = (over: Row = {}): Row => ({
  pluginId: ECHO, status: 'ready', enabled: true, activeVersion: '1.0.0', dataVersion: 1, grantedPermissions: [], installedAt: NOW,
  manifest: { id: ECHO, displayName: 'Echo', description: 'Installed.' }, source: ECHO_REPOSITORY, access: 'private', ...over,
})

describe('a private plugin that a stored key opens', () => {
  it('is listed for whoever manages plugins, ready to install, with its badges and its source', async () => {
    w.publish()
    await paste(ECHO)
    const page = await buildPluginsPage(true)
    expect(page.privateCatalogs).toEqual([])
    expect(page.plugins).toMatchObject([{
      id: ECHO, state: 'not_installed', runtime: 'sandboxed', access: 'private', source: ECHO_REPOSITORY, inCatalog: true, available: { version: '1.0.0' },
    }])
  })

  it('is nothing anyone else is told of, until it is installed', async () => {
    w.publish()
    await paste(ECHO)
    const before = await buildPluginsPage(false)
    expect(before.plugins).toEqual([])
    expect(JSON.stringify(before)).not.toContain('redamon-dist')

    db.seed('pluginInstall', [installed()])
    const after = await buildPluginsPage(false)
    expect(after.plugins).toMatchObject([{ id: ECHO, state: 'ready', access: 'private' }])
    expect(JSON.stringify(after)).not.toContain('redamon-dist')
  })

  it('whose catalog cannot be read is named with the reason, and the rest of the page stands', async () => {
    w.publish()
    await paste(ECHO)
    w.github.tokens = {}
    h.official = [{ ...listed, id: 'other', displayName: 'Other' }]
    const page = await buildPluginsPage(true)
    expect(page.privateCatalogs).toMatchObject([{ repository: ECHO_REPOSITORY, pluginId: ECHO, code: 'access_ended' }])
    expect(page.plugins.map((p) => p.id)).toEqual(['other'])
  })

  it('that is a Core plugin is not of this list, nor a failure of it', async () => {
    w.publish({ key: w.coreSigner, runtime: 'core' })
    await paste(ECHO)
    expect(await buildPluginsPage(true)).toMatchObject({ plugins: [], privateCatalogs: [] })
  })

  it('stays listed while the plugin catalog itself is down', async () => {
    w.publish()
    await paste(ECHO)
    h.officialError = new CatalogError('catalog_unreachable', 'down')
    const page = await buildPluginsPage(true)
    expect(page.catalog.state).not.toBe('ok')
    expect(page.plugins).toMatchObject([{ id: ECHO, state: 'not_installed', access: 'private' }])
  })
})

describe('one id in two catalogs', () => {
  it('an installed plugin is described and updated by where it came from', async () => {
    h.official = [listed]
    w.publish({ versions: [{}, { manifest: { version: '1.1.0' } }] })
    await paste(ECHO)
    db.seed('pluginInstall', [installed()])
    const page = await buildPluginsPage(true)
    expect(page.plugins).toHaveLength(1)
    expect(page.plugins[0]).toMatchObject({ displayName: 'Echo', source: ECHO_REPOSITORY, access: 'private', update: { version: '1.1.0' } })
  })

  it('one installed from the plugin catalog is never offered an update from a repository', async () => {
    h.official = [{ ...listed, releases: [{ ...listed.releases[0], version: '1.0.0' }] }]
    w.publish({ versions: [{ manifest: { version: '9.0.0' } }] })
    await paste(ECHO)
    db.seed('pluginInstall', [installed({ source: 'official', access: 'public' })])
    const page = await buildPluginsPage(true)
    expect(page.plugins).toMatchObject([{ displayName: 'Echo (official)', source: 'official', access: 'public', update: null }])
  })

  it('one that was uninstalled with its data kept may come from either', async () => {
    w.publish()
    await paste(ECHO)
    db.seed('pluginInstall', [installed({ status: 'available', enabled: false, activeVersion: null, source: 'official', access: 'public' })])
    db.seed('pluginData', [{ pluginId: ECHO, ownerType: 'user', ownerId: 'u', userId: 'u', collection: 'items', key: 'a', value: 1, sizeBytes: 1 }])
    const page = await buildPluginsPage(true)
    expect(page.plugins).toMatchObject([{ state: 'not_installed', source: ECHO_REPOSITORY, access: 'private', keptData: true }])
  })
})

it('an installed private plugin with no key left stays on the page and can be removed', async () => {
  db.seed('pluginInstall', [installed({ accessKeyId: null, endDate: null })])
  const page = await buildPluginsPage(true)
  expect(page.plugins).toMatchObject([{ id: ECHO, state: 'ready', access: 'private', source: ECHO_REPOSITORY, inCatalog: null, update: null }])
})
