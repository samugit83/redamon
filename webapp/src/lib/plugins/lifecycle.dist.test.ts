/**
 * A Sandboxed plugin from a distribution repository of its own, through the Manager's real path:
 * nothing is injected but the network, so what runs here is what a route runs. Its catalog and its
 * archives come from there only, and the install records what its access rests on.
 *
 * @vitest-environment node
 */
import path from 'node:path'
import fs from 'node:fs/promises'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { FetchDeps } from './fetchRemote'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown>, audit: [] as Record<string, unknown>[], net: {} as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/audit', async (orig) => ({ ...(await orig<object>()), writeAudit: vi.fn(async (e: Record<string, unknown>) => void h.audit.push(e)) }))
vi.mock('./fetchRemote', async (orig) => {
  const real = await orig<typeof import('./fetchRemote')>()
  return { ...real, fetchRemote: (url: string, opts: Parameters<typeof real.fetchRemote>[1], deps: FetchDeps = {}) => real.fetchRemote(url, opts, { ...h.net, ...deps }) }
})

import { FAKE_API_HOST } from './__testing__/fakeGitHub'
import { OTHER, PLUGIN, repositoryOf } from './__testing__/accessWorld'
import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld } from './__testing__/distWorld'
import { createFakePrisma, type FakePrisma, type Row } from './__testing__/fakePrisma'
import { ADMIN, exists, startLifecycleWorld, type LifecycleWorld } from './__testing__/lifecycleHarness'
import { storeAccessKey } from './access/pasteKey'
import { setNowForTests } from './clock'
import { forgetRecentCatalogs } from './distCatalog'
import { LifecycleError, install, uninstall, update, type InstallInput } from './lifecycle'
import { OFFICIAL_SOURCE } from './pluginSource'
import { DIST_CATALOG_MAX_AGE_MS, reconcile } from './reconcile'
import { pluginAccess } from './registry'

const NOW = new Date('2026-12-01T10:00:00Z')
const PERMS = ['session:read', 'llm:invoke', 'override:skill.text', 'override:user_skill.text']
const ACTOR = { actorId: ADMIN, onBehalfOfUserId: null, actorEmail: 'admin@example.com' }

let db: FakePrisma
let w: LifecycleWorld
let dist: DistWorld
let clock: Date

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.audit = []
  clock = NOW
  setNowForTests(() => clock)
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  db.seed('user', [{ id: ADMIN, email: 'admin@example.com', role: 'admin' }])
  w = await startLifecycleWorld(() => db)
  dist = await startDistWorld(NOW)
  h.net = dist.github.deps as Record<string, unknown>
})
afterEach(async () => {
  await w.close()
  await dist.close()
  setNowForTests(null)
  vi.restoreAllMocks()
})

const row = (id = ECHO) => db.rows('pluginInstall').find((r) => r.pluginId === id)
const keys = () => db.rows('pluginAccessKey').map((k) => k.id)
async function paste(name = 'a', ...ids: string[]) {
  const { key, token } = dist.issue(name, END, ...(ids.length ? ids : [ECHO]))
  return { ...(await storeAccessKey({ accessKey: key, actor: ACTOR }, dist.github.deps)), token }
}
const go = (input: Partial<InstallInput> = {}) =>
  install(ECHO, { version: '1.0.0', acceptedPermissions: PERMS, source: ECHO_REPOSITORY, ...input }, ADMIN)
const upgrade = (input: Partial<InstallInput> = {}) => update(ECHO, { version: '1.1.0', acceptedPermissions: PERMS, ...input }, ADMIN)
async function refusal(p: Promise<unknown>): Promise<LifecycleError> {
  const e = await p.then(() => { throw new Error('it was accepted') }, (err: unknown) => err)
  expect(e).toBeInstanceOf(LifecycleError)
  return e as LifecycleError
}
async function reconcileNow() {
  const r = await reconcile({ registrySkill: async () => null, accessTick: async () => ({ checked: [], deferred: [] }) })
  if ('skipped' in r) throw new Error('reconcile was busy')
  return r
}

describe('installing', () => {
  it('a private one with the pasted key: checked, on the volume, running, and its access on record', async () => {
    dist.publish({ accessHelp: 'mailto:keys@example.com' })
    const { accessKeyId, token } = await paste()
    dist.github.requests.length = 0

    const { plugin } = await go()

    expect(plugin).toMatchObject({ pluginId: ECHO, status: 'ready', activeVersion: '1.0.0' })
    expect(row()).toMatchObject({
      source: ECHO_REPOSITORY, access: 'private', accessKeyId, endDate: new Date('2027-06-30T18:00:00Z'),
      lastCheckAt: NOW, lastCheckResult: 'ok', latestSeenAt: NOW, accessEndedAt: null, lockedAt: null, accessHelp: 'mailto:keys@example.com',
    })
    expect(await exists(path.join(w.root, ECHO, 'versions/1.0.0/plugin.json'))).toBe(true)
    expect(w.runner.options.workers).toMatchObject([{ id: ECHO, version: '1.0.0', state: 'ready' }])
    expect(await pluginAccess(ECHO)).toMatchObject({ state: 'active' })
    // The file's own host is never given the token, and no row of what happened holds it.
    expect(new Set(dist.github.requests.filter((r) => r.headers.authorization).map((r) => r.host))).toEqual(new Set([FAKE_API_HOST]))
    expect(dist.github.requests.some((r) => r.host !== FAKE_API_HOST)).toBe(true)
    expect(JSON.stringify([h.audit, db.rows('pluginInstall'), db.rows('auditLog'), db.rows('pluginPlatformState')])).not.toContain(token)
    // Not a Core plugin, so nothing is rebuilt.
    expect(db.rows('corePluginInstall')).toEqual([])
  })

  it('a public one from its own repository needs no key', async () => {
    dist.publish({ access: 'public' })
    await go()
    expect(row()).toMatchObject({ status: 'ready', source: ECHO_REPOSITORY, access: 'public', accessKeyId: null, endDate: null })
    expect(dist.github.requests.every((r) => r.headers.authorization === undefined)).toBe(true)
    expect(await pluginAccess(ECHO)).toMatchObject({ state: 'active', endsAt: null })
  })

  it('pluginAccess says nothing of a plugin that is not installed', async () => {
    expect(await pluginAccess(ECHO)).toBeNull()
    dist.publish({ access: 'public' })
    await go()
    await uninstall(ECHO, { mode: 'keep', confirm: ECHO }, ADMIN)
    expect(await pluginAccess(ECHO)).toBeNull()
  })
})

describe('an install that is refused, with nothing written', () => {
  afterEach(async () => {
    expect(row()).toBeUndefined()
    expect(await fs.readdir(w.root)).toEqual([])
  })

  it('no key is stored', async () => {
    dist.publish()
    expect(await refusal(go())).toMatchObject({ status: 422, code: 'access_key_required' })
  })

  it('the key ended', async () => {
    dist.publish()
    await paste()
    dist.github.tokens = {}
    expect(await refusal(go())).toMatchObject({ status: 409, code: 'access_ended' })
  })

  it('GitHub cannot be reached', async () => {
    dist.publish()
    await paste()
    dist.github.outage = 'offline'
    expect(await refusal(go())).toMatchObject({ status: 503, code: 'catalog_unavailable', details: ['network_error'] })
  })

  it('the catalog calls a public repository private', async () => {
    dist.publish({ closed: false })
    await paste()
    expect(await refusal(go())).toMatchObject({ status: 409, code: 'access_mismatch' })
  })

  it('the version was revoked, or was never released', async () => {
    dist.publish({ access: 'public', revoked: [{ id: ECHO, version: '1.0.0', reason: 'Broken.' }] })
    expect(await refusal(go())).toMatchObject({ code: 'release_revoked' })
    expect(await refusal(go({ version: '9.9.9' }))).toMatchObject({ code: 'release_not_found' })
  })

  it.each([
    ["another plugin's repository", repositoryOf(OTHER)],
    ['a repository of another owner', 'someone/redamon-dist-echo'],
    ['an address', `https://github.com/${ECHO_REPOSITORY}`],
    ['something else', 7],
    ['null', null],
  ])('the source is %s', async (_what, source) => {
    dist.publish({ access: 'public' })
    expect(await refusal(go({ source: source as string }))).toMatchObject({ status: 400, code: 'invalid_source' })
    expect(dist.github.requests).toEqual([])
  })

  it.each([['installed', null], ['removed, its data kept', NOW]])('a Core plugin has the name: %s', async (_what, removedAt) => {
    db.seed('corePluginInstall', [{ pluginId: ECHO, source: ECHO_REPOSITORY, access: 'private', removedAt }])
    dist.publish({ access: 'public' })
    expect(await refusal(go())).toMatchObject({ status: 409, code: 'id_taken' })
  })
})

it('an archive that is not the one that was signed is refused, and nothing runs', async () => {
  dist.publish({ access: 'public' })
  dist.github.repositories[ECHO_REPOSITORY].releases[0].assets['echo-1.0.0.tar.gz'] = dist.archive({ files: { 'extra.txt': 'x' } }).bytes
  expect(await refusal(go())).toMatchObject({ status: 422, code: 'sha256_mismatch' })
  expect(row()).toMatchObject({ status: 'available', activeVersion: null })
  expect(w.runner.options.workers ?? []).toEqual([])
})

describe('updating', () => {
  const both = [{}, { manifest: { version: '1.1.0' } }]

  it('comes from where the plugin came from, with nobody naming it, and refreshes the access', async () => {
    dist.publish()
    await paste()
    await go()
    dist.publish({ serial: 2, versions: both })
    clock = new Date(NOW.getTime() + 86_400_000)
    dist.github.now = clock
    await upgrade()
    expect(row()).toMatchObject({ activeVersion: '1.1.0', previousVersion: '1.0.0', source: ECHO_REPOSITORY, access: 'private', lastCheckAt: clock, latestSeenAt: clock })
  })

  it('from another source is refused before any catalog is read', async () => {
    dist.publish({ access: 'public', versions: both })
    await go()
    dist.github.requests.length = 0
    expect(await refusal(upgrade({ source: OFFICIAL_SOURCE }))).toMatchObject({ status: 409, code: 'other_source' })
    expect(dist.github.requests).toEqual([])
    expect(row()).toMatchObject({ activeVersion: '1.0.0', source: ECHO_REPOSITORY })
  })

  it('after the access ended is refused, and the installed version goes on', async () => {
    dist.publish({ versions: both })
    await paste()
    await go()
    dist.github.tokens = {}
    expect(await refusal(upgrade())).toMatchObject({ status: 409, code: 'access_ended' })
    expect(row()).toMatchObject({ status: 'ready', activeVersion: '1.0.0' })
    expect(w.runner.options.workers).toMatchObject([{ version: '1.0.0' }])
  })
})

describe('what changes while the files are downloaded', () => {
  /** The real download, once `first` is done. */
  const after = (first: () => Promise<unknown>) => ({
    ...dist.lifecycle, fetchArchive: async (url: string, source: string) => { await first(); return dist.lifecycle.fetchArchive!(url, source) },
  })
  const VERSIONS = [{}, { manifest: { version: '1.1.0' } }]
  const input = (version: string) => ({ version, acceptedPermissions: PERMS, source: ECHO_REPOSITORY })

  it('a key pasted then is the one the plugin has', async () => {
    dist.publish({ versions: VERSIONS })
    await paste()
    let pasted = ''
    await install(ECHO, input('1.0.0'), ADMIN, after(async () => { pasted = (await paste('b')).accessKeyId }))
    expect([row()!.accessKeyId, keys()]).toEqual([pasted, [pasted]])
    await update(ECHO, input('1.1.0'), ADMIN, after(async () => { pasted = (await paste('c')).accessKeyId }))
    expect(row()).toMatchObject({ activeVersion: '1.1.0', accessKeyId: pasted })
    expect(keys()).toEqual([pasted])
  })

  it('a refusal found then stays on record', async () => {
    dist.publish({ versions: VERSIONS })
    const { accessKeyId } = await paste()
    await go()
    const later = new Date(NOW.getTime() + 60_000)
    const found = { lastCheckAt: later, lastCheckResult: 'ended', accessEndedAt: later }
    await update(ECHO, input('1.1.0'), ADMIN, after(() => db.pluginInstall.updateMany({ where: { pluginId: ECHO }, data: found })))
    expect(row()).toMatchObject({ activeVersion: '1.1.0', accessKeyId, ...found })
  })
})

describe('to change the source', () => {
  const note = { pluginId: ECHO, ownerType: 'user', ownerId: ADMIN, userId: ADMIN, collection: 'items', key: 'a', value: 1, sizeBytes: 1 }
  /** The official catalog lists the same plugin. */
  const official = (version = '1.0.0') => install(ECHO, { version, acceptedPermissions: PERMS }, ADMIN, w.deps)
  const data = () => db.rows('pluginData').filter((r) => r.pluginId === ECHO && r.collection === 'items').map((r) => r.key)

  it('uninstall with "keep data" and install from the other: the data stays, both ways', async () => {
    await official()
    db.seed('pluginData', [note])
    await uninstall(ECHO, { mode: 'keep', confirm: ECHO }, ADMIN)

    dist.publish()
    const { accessKeyId } = await paste()
    await go()
    expect(row()).toMatchObject({ status: 'ready', source: ECHO_REPOSITORY, access: 'private', accessKeyId })
    expect(data()).toEqual(['a'])

    await uninstall(ECHO, { mode: 'keep', confirm: ECHO }, ADMIN)
    expect(keys()).toEqual([accessKeyId])
    await official()
    expect(row()).toMatchObject({ status: 'ready', source: OFFICIAL_SOURCE, access: 'public', accessKeyId: null, endDate: null, latestSeenAt: null })
    expect(data()).toEqual(['a'])
    // No install uses it any more.
    expect(keys()).toEqual([])
  })
})

describe('deleting the plugin with its data', () => {
  const purge = async () => {
    db.seed('pluginPlatformState', [{ key: `export:${ECHO}`, value: { at: clock.toISOString() } }])
    const { exportPluginData } = await import('./exportData')
    await exportPluginData(ECHO, ADMIN)
    await uninstall(ECHO, { mode: 'purge', confirm: ECHO }, ADMIN)
  }

  it('forgets its access key and the notices people closed, now or after it was uninstalled with "keep data"', async () => {
    db.seed('corePluginUserNotice', [{ userId: 'u1', pluginId: ECHO }])
    dist.publish()
    await paste()
    await go()
    await purge()
    expect(row()).toBeUndefined()
    expect(keys()).toEqual([])
    expect(db.rows('corePluginUserNotice')).toEqual([])
  })

  it('leaves a key that another plugin uses', async () => {
    db.seed('corePluginInstall', [{ pluginId: OTHER, source: repositoryOf(OTHER), access: 'private', accessKeyId: null, endDate: null, accessEndedAt: null, removedAt: null }])
    dist.publish()
    const { accessKeyId } = await paste('shared', ECHO, OTHER)
    await go()
    await purge()
    expect(keys()).toEqual([accessKeyId])
  })
})

describe('reconciliation', () => {
  const revoked = [{ id: ECHO, version: '1.0.0', reason: 'Broken.' }]

  it('fetches a lost version folder again from the repository it came from', async () => {
    dist.publish()
    await paste()
    await go()
    await fs.rm(path.join(w.root, ECHO), { recursive: true })
    const report = await reconcileNow()
    expect(report.healed).toEqual([ECHO])
    expect(await exists(path.join(w.root, ECHO, 'versions/1.0.0/plugin.json'))).toBe(true)
  })

  it('takes a revocation from the repository of the plugin, asking it once an hour', async () => {
    dist.publish()
    await paste()
    await go()
    expect((await reconcileNow()).distCatalogs).toEqual({ [ECHO_REPOSITORY]: 'loaded' })

    dist.publish({ serial: 2, revoked })
    clock = new Date(NOW.getTime() + DIST_CATALOG_MAX_AGE_MS - 1)
    dist.github.requests.length = 0
    await reconcileNow()
    expect(dist.github.requests.filter((r) => r.path.includes(ECHO_REPOSITORY))).toEqual([])
    expect(row()).toMatchObject({ revokedReason: null })

    clock = new Date(NOW.getTime() + DIST_CATALOG_MAX_AGE_MS)
    await reconcileNow()
    expect(row()).toMatchObject({ revokedReason: 'Broken.', enabled: true })
    expect(w.runner.options.workers).toEqual([])
  })

  it("never takes another plugin's word: a repository revokes only its own plugin", async () => {
    const elsewhere = repositoryOf(PLUGIN)
    dist.publish({ access: 'public' })
    await go()
    db.seed('pluginInstall', [{ pluginId: PLUGIN, status: 'ready', enabled: true, activeVersion: '1.0.0', source: elsewhere, access: 'public', grantedPermissions: [], manifest: {} } as Row])
    const { buildCatalog } = await import('./__testing__/catalogBuilder')
    const { bytes, sigBytes } = buildCatalog({
      serial: 1, key: dist.signer, source: elsewhere, pluginId: PLUGIN, revoked,
      releases: [{ pluginId: PLUGIN, version: '1.0.0', url: `https://github.com/${elsewhere}/releases/download/v1.0.0/${PLUGIN}-1.0.0.tar.gz` }],
    })
    dist.github.repositories[elsewhere] = { private: false, files: { 'catalog.json': bytes, 'catalog.json.sig': sigBytes }, releases: [] }
    forgetRecentCatalogs([elsewhere, ECHO_REPOSITORY])
    const report = await reconcileNow()
    expect(report.distCatalogs).toEqual({ [ECHO_REPOSITORY]: 'loaded', [elsewhere]: 'loaded' })
    expect(row()).toMatchObject({ revokedReason: null, status: 'ready' })
  })

  describe('after a RedAmon that knows no private plugins ran here', () => {
    /** What its columns say once they were dropped and came back. */
    const forget = async () => {
      await db.pluginInstall.update({ where: { pluginId: ECHO }, data: {
        source: OFFICIAL_SOURCE, access: 'public', accessKeyId: null, endDate: null, lastCheckAt: null, lastCheckResult: null, latestSeenAt: null,
      } })
      await db.pluginAccessKey.deleteMany({})
    }

    it('a private plugin is locked until its key is pasted, not free for good', async () => {
      dist.publish()
      await paste()
      await go()
      await forget()
      await reconcileNow()
      expect(row()).toMatchObject({ source: ECHO_REPOSITORY, access: 'private', status: 'ready' })
      expect(await pluginAccess(ECHO)).toMatchObject({ state: 'locked' })
      const { accessKeyId } = await paste('b')
      expect(row()).toMatchObject({ accessKeyId })
      expect(await pluginAccess(ECHO)).toMatchObject({ state: 'active' })
    })

    it('also when GitHub cannot be asked, and one that is open to everyone is not', async () => {
      dist.publish({ access: 'public' })
      await go()
      await forget()
      await reconcileNow()
      expect(row()).toMatchObject({ source: ECHO_REPOSITORY, access: 'public' })
      await forget()
      dist.github.outage = 'offline'
      await reconcileNow()
      expect(row()).toMatchObject({ source: ECHO_REPOSITORY, access: 'private' })
    })

    it.each([
      'https://github.com/samugit83/redamon-plugins/releases/download/echo-1.0.0/echo-1.0.0.tar.gz',
      `https://github.com/${repositoryOf(PLUGIN)}/releases/download/v1.0.0/echo-1.0.0.tar.gz`,
      'https://github.com/someone/redamon-dist-echo/releases/download/v1.0.0/echo-1.0.0.tar.gz',
      undefined,
    ])('one installed from %s stays the plugin catalog\'s', async (url) => {
      dist.publish({ access: 'public' })
      await go()
      await forget()
      await db.pluginInstall.update({ where: { pluginId: ECHO }, data: { catalogEntry: { ...(row()!.catalogEntry as object), url } } })
      await reconcileNow()
      expect(row()).toMatchObject({ source: OFFICIAL_SOURCE, access: 'public' })
    })
  })

  it('goes on without a repository that cannot be read, and says so', async () => {
    dist.publish()
    await paste()
    await go()
    dist.github.outage = { status: 500 }
    const report = await reconcileNow()
    expect(report.distCatalogs).toEqual({ [ECHO_REPOSITORY]: 'unavailable: unknown' })
    expect(row()).toMatchObject({ status: 'ready', revokedReason: null })
  })
})
