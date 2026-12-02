/**
 * The Plugins page asks what uninstalled plugins kept in two reads, whatever their number (PLG-1:
 * it was two reads per row, one after the other), with the same answer per plugin as
 * hasKeptAnything. A person who does not manage plugins never triggers them.
 *
 * @vitest-environment node
 */
import { test, expect, beforeEach, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown>, reads: [] as string[], plugins: [] as unknown[] }))
vi.mock('@/lib/prisma', () => ({
  default: new Proxy({}, {
    get: (_t, table) => {
      const delegate = h.db[table as string]
      if (table !== 'pluginData' && table !== 'pluginOverride') return delegate
      return new Proxy(delegate as object, {
        get: (d, method) => {
          const fn = (d as Record<string, unknown>)[method as string]
          return typeof fn === 'function'
            ? (...a: unknown[]) => { h.reads.push(`${String(table)}.${String(method)}`); return (fn as (...x: unknown[]) => unknown)(...a) }
            : fn
        },
      })
    },
  }),
}))
vi.mock('./catalog', async (orig) => ({
  ...(await orig<typeof import('./catalog')>()),
  loadCatalog: async () => ({
    catalog: { catalogVersion: 1, serial: 1, plugins: h.plugins, revoked: [] },
    keyId: 'k', official: true, serial: 1, warnings: [],
  }),
}))

import { createFakePrisma, type FakePrisma, type Row } from './__testing__/fakePrisma'
import { hasKeptAnything } from './lifecycle'
import { buildPluginsPage } from './pageModel'

const release = { version: '1.0.0', platform: '>=1.0.0 <2.0.0', dataVersion: 1, url: 'https://github.com/o/r/a.tar.gz', sha256: 'b'.repeat(64), permissions: [] }
let db: FakePrisma

const dataRow = (pluginId: string, collection: string): Row => ({
  pluginId, ownerType: 'user', ownerId: 'user-alice', userId: 'user-alice', collection, key: `${pluginId}-${collection}`, value: {}, sizeBytes: 2,
})
const overrideRow = (pluginId: string, extensionPoint: string, status: string): Row => ({
  pluginId, extensionPoint, scopeType: 'user', scopeId: 'user-alice', userId: 'user-alice', targetGroup: 'g', targetKey: `g/${pluginId}`,
  changeSetId: `cs-${pluginId}-${status}`, value: 'v', baseSha256: 'a'.repeat(64), status, createdBy: 'user-alice',
})

beforeEach(() => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.reads = []
  // Listed: a, b. Unlisted: c, d, e, f. All uninstalled except f.
  h.plugins = ['a', 'b'].map((id) => ({ id, displayName: id.toUpperCase(), description: '', releases: [release] }))
  db.seed('pluginInstall', ['a', 'b', 'c', 'd', 'e'].map((pluginId) => ({ pluginId, status: 'available', enabled: false })))
  db.seed('pluginInstall', [{ pluginId: 'f', status: 'ready', enabled: true, activeVersion: '1.0.0' }])
  db.seed('pluginData', [dataRow('a', 'items'), dataRow('c', 'items'), dataRow('d', '__jobs')])
  db.seed('pluginOverride', [overrideRow('e', 'user_skill.text', 'proposed'), overrideRow('b', 'user_skill.text', 'adopted')])
})

test('a manager: two reads in all, and each plugin kept exactly when hasKeptAnything says so', async () => {
  const page = await buildPluginsPage(true)
  expect(h.reads.sort()).toEqual(['pluginData.groupBy', 'pluginOverride.groupBy'])
  const byId = new Map(page.plugins.map((p) => [p.id, p]))
  // Unlisted rows show only when they kept something; listed ones always show, flagged when kept.
  expect([...byId.keys()].sort()).toEqual(['a', 'b', 'c', 'e', 'f'])
  for (const id of ['a', 'b', 'c', 'd', 'e']) {
    expect(byId.get(id)?.keptData === true, id).toBe(await hasKeptAnything(id))
  }
  expect(byId.get('f')?.keptData).toBeUndefined()
})

test('a person who does not manage plugins: no kept-data read, no unlisted leftovers, no flag', async () => {
  const page = await buildPluginsPage(false)
  expect(h.reads).toEqual([])
  expect(page.plugins.map((p) => p.id).sort()).toEqual(['a', 'b', 'f'])
  expect(page.plugins.some((p) => 'keptData' in p)).toBe(false)
})
