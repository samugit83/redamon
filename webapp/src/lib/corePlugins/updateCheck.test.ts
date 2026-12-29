/**
 * What `./redamon.sh update` asks before it merges a new RedAmon: the versions of the installed Core
 * plugins that work with it, staged for all of them or for none.
 *
 * @vitest-environment node
 */
import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  keys: [] as unknown[],
  deps: {} as object,
  work: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./coreKeyring', async (original) => ({ ...(await original<object>()), get CORE_KEYS() { return h.keys } }))
vi.mock('./server.generated', () => ({ CORE_RECORD: null }))
vi.mock('./activeWork', () => ({ workRefusal: h.work }))
// The route passes no transport of its own: it gets the fake GitHub's.
vi.mock('./updateCheck', async (original) => {
  const real = await original<typeof import('./updateCheck')>()
  return { ...real, checkCoreUpdates: (check: never, deps = h.deps) => real.checkCoreUpdates(check, deps) }
})

import { POST } from '@/app/api/internal/core-plugins/update-check/route'
import { OTHER, PLUGIN, repositoryOf } from '@/lib/plugins/__testing__/accessWorld'
import { createFakePrisma, type FakePrisma, type Row } from '@/lib/plugins/__testing__/fakePrisma'
import { storeAccessKey } from '@/lib/plugins/access/pasteKey'
import { setNowForTests } from '@/lib/plugins/clock'
import { startCoreWorld, type CoreWorld, type PublishOptions } from './__testing__/coreWorld'
import { stageCoreInstall } from './install'
import { liveOperations, settleCoreOperations } from './operation'
import { proveHost, type RootProof } from './rootProof'
import { checkCoreUpdates } from './updateCheck'

const NOW = new Date('2027-01-02T03:04:05Z')
const KEY = 'internal-key-of-the-test'
const URL = 'http://localhost/api/internal/core-plugins/update-check'
const NEXT = { redamon: '9.0.0', coreHooks: '1.1.0' }
const FOR_NEXT = { redamon: '>=9.0.0 <10.0.0' }
const ACTOR = { actorId: 'root-1', onBehalfOfUserId: null, actorEmail: null }

let db: FakePrisma
let w: CoreWorld
let at: Date
let said: string[]

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.work.mockReset().mockResolvedValue(null)
  vi.stubEnv('NEXT_PUBLIC_REDAMON_VERSION', '8.2.0')
  vi.stubEnv('INTERNAL_API_KEY', KEY)
  w = await startCoreWorld(NOW)
  h.keys = [w.key]
  h.deps = w.github.deps
  at = NOW
  setNowForTests(() => at)
  said = []
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation((...a) => { said.push(a.map(String).join(' ')) })
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

const ask = (body: unknown = { ...NEXT, plugins: [PLUGIN] }, headers: Record<string, string> = { 'x-internal-key': KEY }) =>
  POST(new NextRequest(URL, { method: 'POST', headers, body: JSON.stringify(body) }))
const look = (...plugins: string[]) => checkCoreUpdates({ target: NEXT, plugins }, w.github.deps)
const stage = async (...plugins: string[]) => (await (await ask({ ...NEXT, plugins })).json()).plugins
const row = (id = PLUGIN) => db.rows('corePluginInstall').find((r) => r.pluginId === id)
const actions = () => db.rows('auditLog').map((a) => a.action).filter((a) => String(a).startsWith('core_plugin.'))

/** Version 1.0.0 is installed, from a repository that also has the others. */
function install(id = PLUGIN, options: PublishOptions = {}, change: Row = {}) {
  w.publish(id, { access: 'public', versions: ['1.0.0', '1.1.0'], ranges: { '1.1.0': FOR_NEXT }, ...options })
  db.seed('corePluginInstall', [{ pluginId: id, version: '1.0.0', source: repositoryOf(id), access: options.access ?? 'public', signer: 'core', ...change }])
}
const pasteKey = (id = PLUGIN) => storeAccessKey(
  { pluginId: id, accessKey: w.issue(id[0], '2027-12-25 18:00:00 UTC', id).key, actor: ACTOR }, w.github.deps)

describe('the version that is chosen', () => {
  it('is the newest that works with both versions', async () => {
    install(PLUGIN, {
      versions: ['1.0.0', '1.3.0', '1.2.0', '1.10.0', '2.0.0', '3.0.0'],
      ranges: { '1.2.0': FOR_NEXT, '1.3.0': FOR_NEXT, '1.10.0': FOR_NEXT, '2.0.0': { ...FOR_NEXT, coreHooks: '>=2.0.0 <3.0.0' }, '3.0.0': { redamon: '>=10.0.0 <11.0.0' } },
    })
    expect(await look(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'covered', version: '1.10.0' }])
  })

  it('is never a revoked one, nor one older than the one installed', async () => {
    install(PLUGIN, { versions: ['0.9.0', '1.0.0', '1.1.0', '1.2.0'], ranges: { '0.9.0': FOR_NEXT, '1.1.0': FOR_NEXT, '1.2.0': FOR_NEXT }, revoked: ['1.2.0'] })
    expect(await look(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'covered', version: '1.1.0' }])
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { version: '1.1.0' } })
    expect(await look(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'none' }])
  })

  it('is looked for and nothing more, when nobody asks to stage it', async () => {
    install()
    await look(PLUGIN)
    expect([w.staged(), row()?.operation, actions()]).toEqual([{}, null, []])
  })
})

describe('when there is none', () => {
  it.each<[string, PublishOptions, Row]>([
    ['none', { versions: ['1.0.0'] }, {}],
    ['none', {}, { source: null }],
    ['refused', { source: repositoryOf(OTHER) }, {}],
  ])('%s', async (answer, options, change) => {
    install(PLUGIN, options, change)
    expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer }])
    expect(w.staged()).toEqual({})
  })

  it.each(['offline', { status: 500 }] as const)('unreachable, when GitHub is %o', async (outage) => {
    install()
    w.github.outage = outage
    expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'unreachable' }])
  })

  it('access_ended, when GitHub refuses the key, and in grace and when locked without asking it', async () => {
    install(PLUGIN, { access: 'private' })
    await pasteKey()
    const { accessKeyId } = db.rows('pluginAccessKey').map((k) => ({ accessKeyId: k.id }))[0]
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { accessKeyId: accessKeyId as string, endDate: new Date('2027-12-25T18:00:00Z') } })
    w.github.tokens = {}
    expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'access_ended' }])
    for (const end of ['2027-01-01T00:00:00Z', '2026-12-01T00:00:00Z']) {
      await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { endDate: new Date(end) } })
      w.github.requests.length = 0
      expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'access_ended' }])
      expect(w.github.requests).toEqual([])
    }
  })

  it('says nothing of a plugin that is not installed', async () => {
    install(PLUGIN, {}, { removedAt: NOW })
    expect(await stage(PLUGIN, OTHER)).toEqual([])
  })
})

describe('what is staged', () => {
  it('is the package the updater installs, for the RedAmon that comes, also while work runs', async () => {
    h.work.mockResolvedValue({ code: 'work_running', message: 'busy', work: ['a scan'] })
    install(PLUGIN, { access: 'private' })
    await pasteKey()
    expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'covered', version: '1.1.0' }])
    const [operationId] = Object.keys(w.staged())
    expect(w.staged()[operationId]).toEqual(['catalog.json', 'catalog.json.sig', 'plugin.tar.gz', 'request.json'])
    // The RedAmon it is for: the updater refuses it under any other, should the update stop.
    expect(w.request(operationId)).toEqual({ op: 'update', id: PLUGIN, version: '1.1.0', redamon: '9.0.0' })
    expect(row()).toMatchObject({ operation: 'update', operationId, version: '1.0.0' })
    expect(db.rows('auditLog').at(-1)).toMatchObject({ action: 'core_plugin.update', actorId: null, source: 'system' })
  })

  it('is every plugin that was asked about', async () => {
    for (const id of [PLUGIN, OTHER]) install(id)
    expect((await stage(PLUGIN, OTHER)).map((a: Row) => a.answer)).toEqual(['covered', 'covered'])
    expect(Object.keys(w.staged()).map((o) => (w.request(o) as { id: string }).id).sort()).toEqual([PLUGIN, OTHER].sort())
    expect(await liveOperations()).toHaveLength(2)
    // Both end when the updater says so, whichever is first.
    w.updater.report(String(row(OTHER)!.operationId), { state: 'failed', reason: 'no', id: OTHER })
    await settleCoreOperations()
    expect((await liveOperations()).map((r) => r.pluginId)).toEqual([PLUGIN])
  })

  it('is nothing when one of them has no version', async () => {
    install()
    install(OTHER, { versions: ['1.0.0'] })
    expect(await stage(PLUGIN, OTHER)).toEqual([{ pluginId: PLUGIN, answer: 'covered', version: '1.1.0' }, { pluginId: OTHER, answer: 'none' }])
    expect([w.staged(), await liveOperations(), actions()]).toEqual([{}, [], []])
  })

  it.each<[string, PublishOptions]>([
    ['a package that is not the signed one', { tamper: (a) => Buffer.concat([a.subarray(0, -1), Buffer.from([a.at(-1)! ^ 1])]) }],
    ['a repository that is open and was signed as private', { access: 'private', closed: false }],
  ])('is nothing when the last of them fails: %s', async (_what, options) => {
    install()
    install(OTHER, options, { access: 'public' })
    expect(await stage(PLUGIN, OTHER)).toEqual([PLUGIN, OTHER].map((pluginId) => ({ pluginId, answer: 'refused' })))
    expect([w.staged(), await liveOperations(), actions()]).toEqual([{}, [], []])
  })

  it('is staged however long GitHub took to say what there is', async () => {
    install()
    const real = Date.now()
    const proof = proveHost(new NextRequest(URL, { headers: { 'x-internal-key': KEY } })) as RootProof
    const checking = checkCoreUpdates({ target: NEXT, plugins: [PLUGIN], stage: proof }, w.github.deps)
    vi.spyOn(Date, 'now').mockReturnValue(real + 200_000)
    expect((await checking)[0].answer).toBe('covered')
  })

  it('is undone for all when the updater can be asked for one alone', async () => {
    for (const id of [PLUGIN, OTHER]) install(id)
    const run = db.$transaction.bind(db)
    vi.spyOn(db, '$transaction').mockImplementation(((fn: (tx: FakePrisma) => Promise<unknown>) => run(async (tx) => {
      const create = tx.auditLog.create.bind(tx.auditLog)
      tx.auditLog.create = (async (a: { data: Row }) => {
        if (a.data.action === 'core_plugin.update' && a.data.targetId === OTHER) throw new Error('no room')
        return create(a as never)
      }) as never
      return fn(tx)
    })) as never)
    expect((await stage(PLUGIN, OTHER)).map((a: Row) => a.answer)).toEqual(['refused', 'refused'])
    expect([w.staged(), await liveOperations()]).toEqual([{}, []])
    // The first had been handed over, and its end is on record like its start.
    expect(actions()).toEqual(['core_plugin.update', 'core_plugin.failed'])
  })
})

describe('beside another operation', () => {
  const chosen = async (id: string, version = '1.0.0') =>
    stageCoreInstall({ proof: proveHost(new NextRequest(URL, { headers: { 'x-internal-key': KEY } })) as RootProof, repository: repositoryOf(id), version }, w.github.deps)

  it('replaces one that waits for the same plugin, as the last update that stopped leaves it', async () => {
    install()
    await stage(PLUGIN)
    const before = row()!.operationId
    expect((await stage(PLUGIN))[0].answer).toBe('covered')
    expect(row()!.operationId).not.toBe(before)
    expect(Object.keys(w.staged())).toEqual([row()!.operationId])
  })

  it('keeps the one that waits when the version for the update cannot be had', async () => {
    const releases: PublishOptions = { access: 'public', versions: ['1.0.0', '1.0.1', '1.1.0'], ranges: { '1.1.0': FOR_NEXT } }
    install(PLUGIN, releases)
    const { operationId } = await chosen(PLUGIN, '1.0.1')
    w.publish(PLUGIN, { ...releases, tamper: (a) => a.subarray(1) })
    expect((await stage(PLUGIN))[0].answer).toBe('refused')
    expect(row()!.operationId).toBe(operationId)
    expect(Object.keys(w.staged())).toEqual([operationId])
  })

  it('leaves one that waits for another plugin: the update carries it out too', async () => {
    install()
    w.publish('third', { access: 'public' })
    const { operationId } = await chosen('third')
    expect((await stage(PLUGIN))[0].answer).toBe('covered')
    expect(Object.keys(w.staged()).sort()).toEqual([operationId, row()!.operationId].sort())
  })

  it('is busy while one is carried out, and leaves it alone', async () => {
    install()
    w.publish('third', { access: 'public' })
    const { operationId } = await chosen('third')
    w.updater.report(operationId, { id: 'third' })
    expect(await stage(PLUGIN)).toEqual([{ pluginId: PLUGIN, answer: 'busy' }])
    expect(Object.keys(w.staged())).toEqual([operationId])
  })

  it('replaces one that an update put in place and did not finish', async () => {
    install()
    await stage(PLUGIN)
    w.updater.report(String(row()!.operationId), { state: 'done', placed: true, switched: true, id: PLUGIN })
    expect((await stage(PLUGIN))[0].answer).toBe('covered')
    expect(Object.keys(w.staged())).toEqual([row()!.operationId])
  })
})

describe('the route', () => {
  it('answers only the master internal key', async () => {
    install()
    vi.stubEnv('SCANNER_API_KEY', 'scanner-key-of-the-test')
    const wrong: Record<string, string>[] = [{}, { 'x-internal-key': 'wrong' }, { 'x-internal-key': 'scanner-key-of-the-test' }]
    for (const headers of wrong) expect((await ask(undefined, headers)).status).toBe(401)
    expect(w.staged()).toEqual({})
  })

  it.each([null, {}, { ...NEXT, plugins: [] }, { ...NEXT, plugins: ['../x'] }, { ...NEXT, redamon: '9', plugins: [PLUGIN] }, { ...NEXT, plugins: [PLUGIN], more: 1 }])('refuses %o', async (body) => {
    expect((await ask(body)).status).toBe(400)
  })

  it('says nothing of the key, in no answer and no log line', async () => {
    install(PLUGIN, { access: 'private', tamper: (a) => a.subarray(1) })
    const { token, key } = w.issue('z', '2027-12-25 18:00:00 UTC', PLUGIN)
    await storeAccessKey({ pluginId: PLUGIN, accessKey: key, actor: ACTOR }, w.github.deps)
    const answer = await ask()
    const text = await answer.text()
    expect(text).toContain('refused')
    expect(said.join('\n')).toContain(PLUGIN)
    for (const secret of [token, key]) expect(text + said.join('\n')).not.toContain(secret)
    expect(answer.headers.get('cache-control')).toBe('no-store')
  })
})
