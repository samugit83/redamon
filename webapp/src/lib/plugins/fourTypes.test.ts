/**
 * The four plugin types, side by side: Sandboxed or Core is decided by the key that signed the catalog,
 * public or private by whether GitHub serves the repository without a token. Nothing here sets a badge,
 * a field or a setting to get a type.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/audit', async (orig) => ({ ...(await orig<object>()), writeAudit: vi.fn() }))
vi.mock('@/lib/corePlugins/activeWork', () => ({ workRefusal: async () => null }))
vi.mock('@/lib/authz/flags', () => ({ rbacFlags: () => ({ identity: true }) }))
vi.mock('@/lib/authz/actAsRefusals', () => ({ refuseWhileActingAs: async () => null }))
vi.mock('@/lib/authz/rootPowers', () => ({ requireRootPower: async () => null }))

import { startCoreWorld, type CoreWorld } from '@/lib/corePlugins/__testing__/coreWorld'
import { CORE_KEYS } from '@/lib/corePlugins/coreKeyring'
import { stageCoreInstall } from '@/lib/corePlugins/install'
import { proveRootPower, type RootProof } from '@/lib/corePlugins/rootProof'
import type { Session } from '@/lib/session'
import { PLUGIN, repositoryOf, type AccessWorld } from './__testing__/accessWorld'
import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld } from './__testing__/distWorld'
import { createFakePrisma, type FakePrisma } from './__testing__/fakePrisma'
import { ADMIN, startLifecycleWorld, type LifecycleWorld } from './__testing__/lifecycleHarness'
import { accessTick } from './access/accessCheck'
import { storeAccessKey } from './access/pasteKey'
import { setNowForTests } from './clock'
import type { TrustedKey } from './keyring'
import { install } from './lifecycle'
import { OFFICIAL_SOURCE } from './pluginSource'

const NOW = new Date('2027-01-02T03:04:05Z')
const DAY = 86_400_000
const PERMS = ['session:read', 'llm:invoke', 'override:skill.text', 'override:user_skill.text']
const CORE_REPOSITORY = repositoryOf(PLUGIN)

let db: FakePrisma
let clock: Date
let runner: LifecycleWorld
let boxed: DistWorld
let core: CoreWorld

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  clock = NOW
  setNowForTests(() => clock)
  vi.stubEnv('NEXT_PUBLIC_REDAMON_VERSION', '8.2.0')
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  runner = await startLifecycleWorld(() => db)
  boxed = await startDistWorld(NOW)
  core = await startCoreWorld(NOW)
  ;(CORE_KEYS as TrustedKey[]).push(core.key)
})
afterEach(async () => {
  ;(CORE_KEYS as TrustedKey[]).splice(CORE_KEYS.indexOf(core.key), 1)
  setNowForTests(null)
  await runner.close()
  await core.close()
  await boxed.close()
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

const paste = (w: AccessWorld, id: string) =>
  storeAccessKey({ accessKey: w.issue('a', END, id).key, actor: { actorId: ADMIN, onBehalfOfUserId: null, actorEmail: null } as never }, w.github.deps)
const installBoxed = (source: string = ECHO_REPOSITORY) =>
  install(ECHO, { version: '1.0.0', acceptedPermissions: PERMS, source }, ADMIN, source === OFFICIAL_SOURCE ? runner.deps : boxed.lifecycle)
async function stageCore() {
  const request = new NextRequest('http://localhost/api/core-plugins', { method: 'POST' })
  const proof = await proveRootPower(request, { userId: 'root-1', email: 'root@example.com' } as unknown as Session, 'password') as RootProof
  return stageCoreInstall({ proof, repository: CORE_REPOSITORY, version: '1.0.0' }, core.github.deps)
}
const sentToken = (w: AccessWorld) => w.github.requests.some((r) => r.headers.authorization !== undefined)
/** What the daily check asks about, a day later. */
async function checkedNextDay(w: AccessWorld) {
  clock = new Date(NOW.getTime() + DAY)
  w.github.now = clock
  return (await accessTick({ startedAt: new Date(NOW.getTime() - DAY), ...w.github.deps })).checked
}

describe('Sandboxed + Public', () => {
  it('from the plugin catalog, as always: no key, no check, nothing asked of a repository', async () => {
    await installBoxed(OFFICIAL_SOURCE)
    expect(db.rows('pluginInstall')).toMatchObject([{ status: 'ready', source: OFFICIAL_SOURCE, access: 'public', accessKeyId: null, endDate: null }])
    expect(await checkedNextDay(boxed)).toEqual([])
    expect(boxed.github.requests).toEqual([])
  })
})

describe('Sandboxed + Private', () => {
  it('from its repository with a key: it runs at once in the plugin runner, and is checked every day', async () => {
    boxed.publish()
    await paste(boxed, ECHO)
    await installBoxed()
    expect(db.rows('pluginInstall')).toMatchObject([{ status: 'ready', source: ECHO_REPOSITORY, access: 'private' }])
    expect(runner.runner.options.workers).toMatchObject([{ id: ECHO, state: 'ready' }])
    expect(core.staged()).toEqual({})
    expect(await checkedNextDay(boxed)).toEqual([{ pluginId: ECHO, result: 'ok' }])
  })
})

describe('Core + Public', () => {
  it('from its repository with no token: staged for the updater, never run by the plugin runner, never checked', async () => {
    core.publish(PLUGIN, { access: 'public' })
    const { operationId } = await stageCore()
    expect(sentToken(core)).toBe(false)
    expect(Object.keys(core.staged())).toEqual([operationId])
    expect(db.rows('corePluginInstall')).toMatchObject([{ pluginId: PLUGIN, access: 'public', accessKeyId: null, endDate: null }])
    expect(db.rows('pluginInstall')).toEqual([])
    expect(await checkedNextDay(core)).toEqual([])
  })
})

describe('Core + Private', () => {
  it('the same with a key, and checked every day', async () => {
    core.publish(PLUGIN)
    await expect(stageCore()).rejects.toMatchObject({ code: 'needs_key' })
    const { accessKeyId } = await paste(core, PLUGIN)
    const { operationId } = await stageCore()
    expect(sentToken(core)).toBe(true)
    expect(Object.keys(core.staged())).toEqual([operationId])
    expect(db.rows('corePluginInstall')).toMatchObject([{ access: 'private', accessKeyId }])
    expect(await checkedNextDay(core)).toEqual([{ pluginId: PLUGIN, result: 'ok' }])
  })
})

describe('no type passes for another', () => {
  it("a Core plugin's repository installs nothing as a Sandboxed plugin", async () => {
    boxed.publish({ access: 'public', key: boxed.coreSigner })
    await expect(installBoxed()).rejects.toMatchObject({ code: 'catalog_unavailable', details: ['core_catalog'] })
    boxed.publish({ access: 'public', runtime: 'core' })
    await expect(installBoxed()).rejects.toMatchObject({ code: 'catalog_unavailable', details: ['schema_invalid'] })
    expect(db.rows('pluginInstall')).toEqual([])
  })

  it("a Sandboxed plugin's repository installs nothing as a Core plugin", async () => {
    const { bytes, sigBytes } = boxed.catalog({ access: 'public' })
    core.github.repositories[CORE_REPOSITORY] = { private: false, files: { 'catalog.json': bytes, 'catalog.json.sig': sigBytes }, releases: [] }
    await expect(stageCore()).rejects.toMatchObject({ code: 'unknown_key' })
    expect(core.staged()).toEqual({})
    expect(db.rows('corePluginInstall')).toEqual([])
  })

  it('a catalog that says public of a closed repository, or private of an open one, installs nothing', async () => {
    boxed.publish({ access: 'public', closed: true })
    await paste(boxed, ECHO)
    await expect(installBoxed()).rejects.toMatchObject({ code: 'access_mismatch' })
    core.publish(PLUGIN, { access: 'private', closed: false })
    await expect(stageCore()).rejects.toMatchObject({ code: 'access_mismatch' })
    expect([...db.rows('pluginInstall'), ...db.rows('corePluginInstall')]).toEqual([])
  })
})
