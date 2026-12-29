/**
 * Add plugin, as Root: a pasted key is stored only after every catalog it opens was read and checked,
 * whichever type each plugin has, and the answer says what can be installed and nothing of the key.
 *
 * @vitest-environment node
 */
import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown>, keys: [] as unknown[] }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./coreKeyring', async (original) => ({ ...(await original<object>()), get CORE_KEYS() { return h.keys } }))
vi.mock('./server.generated', () => ({ CORE_RECORD: null }))

import { OTHER, PLUGIN, repositoryOf } from '@/lib/plugins/__testing__/accessWorld'
import { ECHO, ECHO_REPOSITORY, startDistWorld, type DistWorld, type PublishEcho } from '@/lib/plugins/__testing__/distWorld'
import { createFakePrisma, type FakePrisma } from '@/lib/plugins/__testing__/fakePrisma'
import { AccessKeyRefused } from '@/lib/plugins/access/pasteKey'
import { CatalogError } from '@/lib/plugins/catalog'
import { setNowForTests } from '@/lib/plugins/clock'
import { DistRepoError } from '@/lib/plugins/distRepo'
import { startCoreWorld, type CoreWorld } from './__testing__/coreWorld'
import { addFromRepository, addWithKey, versionsOf } from './addPlugin'
import { CorePackageError } from './coreCatalog'
import { DataDeletionFailed } from './dataDeletion'
import { CoreInstallRefused } from './install'
import { CoreOperationBusy } from './operation'
import { coreRefusal } from './refusals'
import { CoreRemovalRefused } from './removal'
import { repositoryFor } from './repositoryFor'
import { proveHost, type RootProof } from './rootProof'

const NOW = new Date('2027-01-02T03:04:05Z')
const END = '2027-06-30 18:00:00 UTC'
const INTERNAL = 'internal-key-of-the-test'

let db: FakePrisma
let sandboxed: DistWorld
let w: CoreWorld
let said: string[]

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.keys = []
  vi.stubEnv('NEXT_PUBLIC_REDAMON_VERSION', '8.2.0')
  vi.stubEnv('INTERNAL_API_KEY', INTERNAL)
  sandboxed = await startDistWorld(NOW)
  w = await startCoreWorld(NOW)
  h.keys.push(w.key)
  setNowForTests(() => NOW)
  said = []
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation((...a) => { said.push(a.map(String).join(' ')) })
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
  await sandboxed.close()
})

const proof = () => proveHost(new NextRequest('http://localhost/x', { method: 'POST', headers: { 'x-internal-key': INTERNAL } })) as RootProof
/** The Sandboxed plugin's repository, on the same GitHub as the Core ones. */
function publishEcho(options: PublishEcho = {}) {
  sandboxed.publish(options)
  w.github.repositories[ECHO_REPOSITORY] = sandboxed.github.repositories[ECHO_REPOSITORY]
}
const add = (key: string, pluginId?: string) => addWithKey({ proof: proof(), accessKey: key, pluginId }, w.github.deps)
const failure = (run: Promise<unknown>) => run.then(() => { throw new Error('it was taken') }, (e: unknown) => e as Error & { code?: string })
const keys = () => db.rows('pluginAccessKey')

describe('a pasted key', () => {
  it('is stored once, and answered with every plugin it opens and what of each can be installed', async () => {
    w.publish(PLUGIN, { versions: ['1.0.0', '1.10.0', '1.9.0', '2.0.0'], revoked: ['1.9.0'], ranges: { '2.0.0': { redamon: '>=9.0.0 <10.0.0' } } })
    publishEcho()
    const { key, token } = w.issue('a', END, PLUGIN, ECHO)
    const added = await add(key)
    expect(added.endDate).toBe('2027-06-30T18:00:00.000Z')
    expect(added.plugins.map((p) => [p.id, p.runtime, p.access, p.repository, p.installedVersion])).toEqual([
      [PLUGIN, 'core', 'private', repositoryOf(PLUGIN), null], [ECHO, 'sandboxed', 'private', ECHO_REPOSITORY, null],
    ])
    expect(added.plugins[0].versions.map((v) => [v.version, v.problem === null])).toEqual([['2.0.0', false], ['1.10.0', true], ['1.9.0', false], ['1.0.0', true]])
    expect(added.plugins[1].versions).toEqual([{ version: '1.0.0', problem: null }])
    expect(keys()).toHaveLength(1)
    // Neither the answer, nor the log, nor any row holds the token as it is.
    const everything = JSON.stringify([added, said, keys(), db.rows('auditLog')])
    expect(everything).not.toContain(token)
    expect(everything).not.toContain(key)
  })

  it('installs nothing', async () => {
    w.publish(PLUGIN)
    await add(w.issue('a', END, PLUGIN).key)
    expect([w.staged(), db.rows('corePluginInstall'), db.rows('pluginInstall')]).toEqual([{}, [], []])
  })

  it.each<[string, () => void]>([
    ['one of its catalogs is signed by nobody RedAmon trusts', () => { w.publish(PLUGIN); w.publish(OTHER); h.keys.length = 0 }],
    ['one of its catalogs is of another plugin', () => { w.publish(PLUGIN); w.publish(OTHER, { catalogOf: PLUGIN }) }],
    ['one of its repositories is open, though the plugin says it is private', () => { w.publish(PLUGIN); w.publish(OTHER, { closed: false }) }],
    ['one of its repositories holds no catalog', () => w.publish(PLUGIN)],
  ])('is not stored when %s', async (_why, publish) => {
    publish()
    const refused = await failure(add(w.issue('a', END, PLUGIN, OTHER).key))
    expect([409, 422]).toContain(coreRefusal(refused)?.status)
    expect(keys()).toEqual([])
  })

  it('that renews a plugin must open that plugin', async () => {
    w.publish(PLUGIN)
    w.publish(OTHER)
    expect(coreRefusal(await failure(add(w.issue('a', END, OTHER).key, PLUGIN)))).toMatchObject({ code: 'access_key_other_plugin' })
    expect(keys()).toEqual([])
  })

  it('takes one fresh proof', async () => {
    w.publish(PLUGIN)
    const used = proof()
    const { key } = w.issue('a', END, PLUGIN)
    await addWithKey({ proof: used, accessKey: key }, w.github.deps)
    await expect(addWithKey({ proof: used, accessKey: key }, w.github.deps)).rejects.toThrow('fresh proof')
  })
})

describe('a repository', () => {
  it('of a public Core plugin needs no key', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const added = await addFromRepository({ proof: proof(), repository: repositoryOf(PLUGIN) }, w.github.deps)
    expect(added).toMatchObject({ endDate: null, plugins: [{ id: PLUGIN, access: 'public', versions: [{ version: '1.0.0', problem: null }] }] })
    expect(keys()).toEqual([])
  })

  it('of a private one is refused without its key', async () => {
    w.publish(PLUGIN)
    expect(coreRefusal(await failure(addFromRepository({ proof: proof(), repository: repositoryOf(PLUGIN) }, w.github.deps)))).not.toBeNull()
  })

  it('of a plugin already here is asked for its versions, with the one installed', async () => {
    w.publish(PLUGIN, { access: 'public', versions: ['1.0.0', '1.1.0'] })
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, version: '1.0.0', source: repositoryOf(PLUGIN), access: 'public' }])
    expect(await versionsOf(PLUGIN, w.github.deps)).toMatchObject({ installedVersion: '1.0.0', versions: [{ version: '1.1.0' }, { version: '1.0.0' }] })
  })
})

describe('where an installation reads from', () => {
  it('is the plugin’s own repository, asked for or on record', async () => {
    expect(await repositoryFor(PLUGIN, repositoryOf(PLUGIN))).toBe(repositoryOf(PLUGIN))
    expect((await failure(repositoryFor(PLUGIN, repositoryOf(OTHER)))).code).toBe('wrong_repository')
    expect((await failure(repositoryFor(PLUGIN))).code).toBe('no_source')
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, version: '1.0.0', access: 'public', source: repositoryOf(PLUGIN) }])
    expect(await repositoryFor(PLUGIN)).toBe(repositoryOf(PLUGIN))
  })
})

it('every refusal of the library has an answer, and an error nobody meant has none', () => {
  const answers: [unknown, number, string][] = [
    [new CoreInstallRefused('no_source', 'x'), 409, 'no_source'],
    [new CoreRemovalRefused('work_running', 'x'), 409, 'work_running'],
    [new CoreOperationBusy(), 409, 'core_plugin_operation'],
    [new CorePackageError('unknown_key', 'x'), 422, 'unknown_key'],
    [new AccessKeyRefused('prefix', 'x'), 422, 'access_key_prefix'],
    [new AccessKeyRefused('not_checked', 'x'), 502, 'access_key_not_checked'],
    [new AccessKeyRefused('vault_unavailable', 'x'), 503, 'access_key_vault_unavailable'],
    [new DistRepoError('unknown', 'x'), 502, 'repository_unknown'],
    [new CatalogError('schema_invalid', 'x'), 422, 'catalog_invalid'],
    [new DataDeletionFailed('the files', new Error('EACCES /secret/path')), 500, 'data_deletion_failed'],
  ]
  for (const [error, status, code] of answers) expect(coreRefusal(error)).toMatchObject({ status, code })
  expect(coreRefusal(answers.at(-1)![0])!.error).not.toContain('/secret/path')
  expect(coreRefusal(new TypeError('x is not a function'))).toBeNull()
})
