/**
 * Installing a Core plugin, the webapp's half: what is refused and leaves nothing behind, what is handed
 * to the updater, and how the operation ends, whichever process sees the end.
 *
 * @vitest-environment node
 */
import { readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { NextRequest, NextResponse } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  keys: [] as unknown[],
  record: { CORE_RECORD: null as unknown },
  identity: true,
  work: vi.fn(),
  acting: vi.fn(),
  root: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./coreKeyring', async (original) => ({ ...(await original<object>()), get CORE_KEYS() { return h.keys } }))
vi.mock('./server.generated', () => h.record)
vi.mock('./activeWork', () => ({ workRefusal: h.work }))
vi.mock('@/lib/authz/flags', () => ({ rbacFlags: () => ({ identity: h.identity }) }))
vi.mock('@/lib/authz/actAsRefusals', () => ({ refuseWhileActingAs: h.acting }))
vi.mock('@/lib/authz/rootPowers', () => ({ requireRootPower: h.root }))

import { PLUGIN, repositoryOf } from '@/lib/plugins/__testing__/accessWorld'
import { createFakePrisma, type FakePrisma, type Row } from '@/lib/plugins/__testing__/fakePrisma'
import { setNowForTests } from '@/lib/plugins/clock'
import { storeAccessKey } from '@/lib/plugins/access/pasteKey'
import type { Session } from '@/lib/session'
import { startCoreWorld, type CoreWorld, type PublishOptions } from './__testing__/coreWorld'
import { giveUpCoreOperation, stageCoreInstall } from './install'
import { coreOperationRefusal } from './maintenance'
import { STUCK_AFTER_MS, lastEnd, liveOperation, operationView, settleCoreOperations } from './operation'
import { proveRootPower, type RootProof } from './rootProof'

const NOW = new Date('2027-01-02T03:04:05Z')
const REPOSITORY = repositoryOf(PLUGIN)
const ROOT = { userId: 'root-1', email: 'root@example.com' } as unknown as Session
const ACTOR = { actorId: 'root-1', onBehalfOfUserId: null, actorEmail: null }
const BUSY = { code: 'work_running', message: 'Stop what is running first: an agent run on Acme.', work: ['an agent run on Acme'] }
const request = new NextRequest('http://localhost/api/core-plugins', { method: 'POST' })

let db: FakePrisma
let w: CoreWorld
let at: Date

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.identity = true
  h.record.CORE_RECORD = null
  h.work.mockReset().mockResolvedValue(null)
  h.acting.mockReset().mockResolvedValue(null)
  h.root.mockReset().mockResolvedValue(null)
  vi.stubEnv('NEXT_PUBLIC_REDAMON_VERSION', '8.2.0')
  w = await startCoreWorld(NOW)
  h.keys = [w.key]
  at = NOW
  setNowForTests(() => at)
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

const later = (ms: number) => { at = new Date(at.getTime() + ms) }
const prove = async () => await proveRootPower(request, ROOT, 'password') as RootProof
const stage = async (version = '1.0.0', repository = REPOSITORY) =>
  stageCoreInstall({ proof: await prove(), repository, version }, w.github.deps)
const refusal = (p: Promise<unknown>) => p.then(() => { throw new Error('it was not refused') }, (e: unknown) => e as Error & { code?: string })
const row = (id = PLUGIN) => db.rows('corePluginInstall').find((r) => r.pluginId === id)
const audits = () => db.rows('auditLog').filter((a) => String(a.action).startsWith('core_plugin.'))
const built = (version: string, change: Row = {}) => {
  h.record.CORE_RECORD = { sha256: 'r', plugins: [{
    id: PLUGIN, version, archiveSha256: w.sha256Of(PLUGIN, version), treeSha256: 't'.repeat(64), signer: 'core', source: REPOSITORY,
    features: [], alwaysAvailable: [], owns: {}, ...change,
  }] }
}
const pasteKey = () => storeAccessKey(
  { pluginId: PLUGIN, accessKey: w.issue('a', '2027-12-25 18:00:00 UTC', PLUGIN).key, actor: ACTOR }, w.github.deps)

/** What a refusal leaves: no staged file, no row of a plugin that was never installed, no audit row. */
async function expectNothingHappened() {
  expect(w.staged()).toEqual({})
  expect(row()).toBeUndefined()
  expect(audits()).toEqual([])
  expect(await coreOperationRefusal()).toBeNull()
}

describe("Root's proof", () => {
  it('is what every Core operation takes, once and fresh', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const forged = { actor: ACTOR } as RootProof
    await expect(stageCoreInstall({ proof: forged, repository: REPOSITORY, version: '1.0.0' }, w.github.deps)).rejects.toThrow(/fresh proof/)
    const proof = await prove()
    await refusal(stageCoreInstall({ proof, repository: REPOSITORY, version: '9.9.9' }, w.github.deps))
    await expect(stageCoreInstall({ proof, repository: REPOSITORY, version: '1.0.0' }, w.github.deps)).rejects.toThrow(/fresh proof/)
    const old = await prove()
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 61_000)
    await expect(giveUpCoreOperation({ proof: old, pluginId: PLUGIN })).rejects.toThrow(/fresh proof/)
    await expectNothingHappened()
  })

  it('is refused with accounts that have no Root, with the command that works there', async () => {
    h.identity = false
    const answer = await proveRootPower(request, ROOT, 'password') as NextResponse
    expect(answer.status).toBe(403)
    expect((await answer.json()).error).toContain('./redamon.sh core-plugin apply')
    expect(h.root).not.toHaveBeenCalled()
  })

  it('is refused while acting as someone, before the password is asked for', async () => {
    h.acting.mockResolvedValue(NextResponse.json({ code: 'not_while_acting_as' }, { status: 403 }))
    expect((await proveRootPower(request, ROOT, 'password') as NextResponse).status).toBe(403)
    expect(h.acting).toHaveBeenCalledWith({ session: ROOT, always: true }, 'manage_core_plugins')
    expect(h.root).not.toHaveBeenCalled()
  })

  it('is refused to anyone but Root', async () => {
    h.root.mockResolvedValue(NextResponse.json({ code: 'root_only' }, { status: 403 }))
    expect((await proveRootPower(request, ROOT, 'password') as NextResponse).status).toBe(403)
    expect(h.root).toHaveBeenCalledWith(request, ROOT, 'password', expect.stringContaining('Only Root'))
  })
})

describe('an installation that is refused leaves nothing', () => {
  it('while work runs', async () => {
    w.publish(PLUGIN, { access: 'public' })
    h.work.mockResolvedValue(BUSY)
    expect(await refusal(stage())).toMatchObject({ code: 'work_running', message: BUSY.message, details: BUSY.work })
    expect(h.work).toHaveBeenCalledWith('Installing', 'installed')
    await expectNothingHappened()
  })

  it('when work began between the first look and the start', async () => {
    w.publish(PLUGIN, { access: 'public' })
    h.work.mockResolvedValueOnce(null).mockResolvedValueOnce(BUSY)
    expect((await refusal(stage())).code).toBe('work_running')
    await expectNothingHappened()
  })

  it.each<[string, PublishOptions, string]>([
    ['an archive that is not the signed one', { tamper: (a: Buffer) => { const b = Buffer.from(a); b[b.length - 1] ^= 1; return b } }, 'archive_invalid'],
    ['a longer archive', { tamper: (a: Buffer) => Buffer.concat([a, Buffer.alloc(1)]) }, 'unknown'],
    ['a revoked version', { revoked: ['1.0.0'] }, 'revoked'],
    ["another plugin's genuine catalog", { catalogOf: 'second' }, 'wrong_repository'],
    ['a genuine catalog of this plugin for another repository', { source: `someone/redamon-dist-${PLUGIN}` }, 'wrong_repository'],
    ['a catalog that says public in a closed repository', { access: 'public', closed: true }, 'access_mismatch'],
    ['a catalog that says private in an open repository', { access: 'private', closed: false }, 'access_mismatch'],
  ])('for %s', async (_what, options, code) => {
    w.publish(PLUGIN, { access: 'public', ...options })
    await pasteKey().catch(() => {})
    expect(await refusal(stage())).toMatchObject({ code })
    await expectNothingHappened()
  })

  it('for a key that does not sign Core plugins, a missing version and a missing file', async () => {
    w.publish(PLUGIN, { access: 'public' })
    expect((await refusal(stage('2.0.0'))).code).toBe('no_such_version')
    w.github.repositories[REPOSITORY].releases = []
    expect((await refusal(stage())).code).toBe('no_archive')
    h.keys = [{ ...w.key, keyId: 'other' }]
    expect((await refusal(stage())).code).toBe('unknown_key')
    await expectNothingHappened()
  })

  it('for a list of its own that names what is not its own', async () => {
    w.publish(PLUGIN, { access: 'public', manifest: { owns: { graphLabels: ['Domain'] } } })
    expect(await refusal(stage())).toMatchObject({ code: 'not_its_own', message: expect.stringContaining("Domain, a label of RedAmon's own") })
    w.publish(PLUGIN, { access: 'public', manifest: { owns: { graphLabels: ['ExampleNode'] } } })
    db.seed('corePluginInstall', [{ pluginId: 'second', version: '1.0.0', access: 'public', removedAt: NOW, owns: { graphLabels: ['ExampleNode'] } }])
    expect(await refusal(stage())).toMatchObject({ code: 'not_its_own', message: expect.stringContaining('a label of second') })
    await expectNothingHappened()
  })

  it('for a private plugin with no key', async () => {
    w.publish(PLUGIN)
    expect((await refusal(stage())).code).toBe('needs_key')
    await expectNothingHappened()
  })

  it('for a name a Sandboxed plugin has', async () => {
    w.publish(PLUGIN, { access: 'public' })
    db.seed('pluginInstall', [{ pluginId: PLUGIN, status: 'ready' }])
    expect((await refusal(stage())).code).toBe('id_taken')
    await expectNothingHappened()
  })

  it('when the audit row cannot be written: the updater is not asked', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const run = db.$transaction.bind(db)
    vi.spyOn(db, '$transaction').mockImplementation(((fn: (tx: FakePrisma) => Promise<unknown>) => run((tx) => {
      tx.auditLog.create = async () => { throw new Error('no room') }
      return fn(tx)
    })) as never)
    expect((await refusal(stage())).message).toBe('no room')
    await expectNothingHappened()
  })
})

describe('a package that is handed to the updater', () => {
  it('is what was signed, readable by the updater, with one audit row', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const { operationId, operation } = await stage()
    expect(operation).toBe('install')
    expect(w.staged()).toEqual({ [operationId]: ['catalog.json', 'catalog.json.sig', 'plugin.tar.gz', 'request.json'] })
    expect(w.request(operationId)).toEqual({ op: 'install', id: PLUGIN, version: '1.0.0' })
    const folder = path.join(w.staging, operationId)
    expect(readFileSync(path.join(folder, 'catalog.json'))).toEqual(w.github.repositories[REPOSITORY].files['catalog.json'])
    expect(statSync(folder).mode & 0o777).toBe(0o755)
    expect(statSync(path.join(folder, 'plugin.tar.gz')).mode & 0o777).toBe(0o644)
    expect(audits()).toEqual([expect.objectContaining({
      action: 'core_plugin.install', actorId: 'root-1', targetId: PLUGIN, source: 'admin',
      after: { version: '1.0.0', archiveSha256: w.sha256Of(PLUGIN, '1.0.0'), keyId: w.keyId, devKey: false, source: REPOSITORY, access: 'public' },
    })])
  })

  it('is one at a time, of two that began together', async () => {
    for (const id of [PLUGIN, 'second']) w.publish(id, { access: 'public' })
    const ends = await Promise.allSettled([stage(), stage('1.0.0', repositoryOf('second'))])
    expect(ends.map((e) => e.status).sort()).toEqual(['fulfilled', 'rejected'])
    expect(ends.find((e) => e.status === 'rejected')).toMatchObject({ reason: { name: 'CoreOperationBusy' } })
    expect(Object.keys(w.staged())).toHaveLength(1)
  })

  it('is not asked for once another operation took its place', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const other = 'b'.repeat(32)
    h.work.mockResolvedValueOnce(null).mockImplementationOnce(async () => {
      await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { operationId: other } })
      return null
    })
    expect((await refusal(stage())).name).toBe('CoreOperationBusy')
    expect(row()).toMatchObject({ operationId: other, operationArgs: { handedOver: false } })
    expect(audits()).toEqual([])
    expect(Object.values(w.staged()).flat()).not.toContain('request.json')
  })

  it('stops new work until the updater is done, and is then installed', async () => {
    w.publish(PLUGIN, { access: 'public', accessHelp: 'Write to us.' })
    const { operationId } = await stage()
    expect(await coreOperationRefusal()).toMatchObject({ status: 409, code: 'core_plugin_operation' })
    expect(await operationView((await liveOperation())!)).toMatchObject({ state: 'waiting', version: '1.0.0' })
    w.updater.report(operationId, { step: 'building agent' })
    expect(await operationView((await liveOperation())!)).toMatchObject({ state: 'running', step: 'building agent' })
    expect((await refusal(stage())).name).toBe('CoreOperationBusy')

    w.updater.report(operationId, { state: 'done' })
    built('1.0.0')
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({
      owns: {}, version: '1.0.0', signer: 'core', runtime: 'core', archiveSha256: w.sha256Of(PLUGIN, '1.0.0'), installedByUserId: 'root-1',
      installedAt: NOW, source: REPOSITORY, access: 'public', accessHelp: 'Write to us.', operation: null, operationId: null, operationStartedAt: null,
    })
    expect(w.staged()).toEqual({})
    expect(audits()).toHaveLength(1)
  })

  it('of a private plugin is read with its key, which never leaves the webapp', async () => {
    w.publish(PLUGIN)
    const { accessKeyId } = await pasteKey()
    const { operationId } = await stage()
    expect(row()).toMatchObject({ access: 'private', accessKeyId, endDate: new Date('2027-12-25T18:00:00Z'), lastCheckResult: 'ok' })
    const token = Object.keys(w.github.tokens)[0]
    for (const name of w.staged()[operationId]) expect(readFileSync(path.join(w.staging, operationId, name)).includes(token)).toBe(false)
    expect(JSON.stringify(db.rows('auditLog'))).not.toContain(token)
  })

  it('takes a second stored key when GitHub refuses the first', async () => {
    w.publish(PLUGIN)
    await pasteKey()
    const good = w.issue('b', '2027-11-25 18:00:00 UTC', PLUGIN, 'second')
    const { accessKeyId } = await storeAccessKey({ pluginId: 'second', accessKey: good.key, actor: ACTOR }, w.github.deps)
    for (const token of Object.keys(w.github.tokens)) if (token !== good.token) delete w.github.tokens[token]
    await stage()
    expect(row()).toMatchObject({ accessKeyId })
  })

  it('updates an installed plugin, only from where it came from', async () => {
    w.publish(PLUGIN, { access: 'public', versions: ['1.1.0', '1.0.0'] })
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, version: '1.0.0', source: 'someone/redamon-dist-example', access: 'public' }])
    expect((await refusal(stage('1.1.0'))).code).toBe('other_source')
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { source: REPOSITORY } })
    const { operationId, operation } = await stage('1.1.0')
    expect([operation, w.request(operationId)]).toEqual(['update', { op: 'update', id: PLUGIN, version: '1.1.0' }])
    expect(row()).toMatchObject({ version: '1.0.0', operation: 'update' })
    expect(audits()[0]).toMatchObject({ action: 'core_plugin.update', before: { version: '1.0.0', removed: false } })
  })
})

describe('an operation that does not end well', () => {
  const seedInstalled = () => {
    w.publish(PLUGIN, { access: 'public', versions: ['1.1.0', '1.0.0'] })
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, version: '1.0.0', source: REPOSITORY, access: 'public', signer: 'core' }])
  }

  it('leaves the installed version, says why, and lets work start again', async () => {
    seedInstalled()
    const { operationId } = await stage('1.1.0')
    w.updater.report(operationId, { state: 'failed', reason: 'the image of agent did not build. Nothing was changed', code: null, id: PLUGIN, version: '1.1.0' })
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.0.0', operation: null })
    expect(audits()[1]).toMatchObject({ action: 'core_plugin.failed', actorId: null, source: 'system', after: { version: '1.1.0', reason: expect.stringContaining('did not build') } })
    expect(await lastEnd(PLUGIN)).toMatchObject({ state: 'failed', reason: expect.stringContaining('did not build') })
    expect(w.staged()).toEqual({})
  })

  it('forgets a plugin whose first installation failed', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const { operationId } = await stage()
    w.updater.report(operationId, { state: 'failed', reason: 'no' })
    await settleCoreOperations()
    expect(row()).toBeUndefined()
  })

  describe('after the switch', () => {
    const switched = { state: 'failed', switched: true, reason: 'example is installed, but agent did not start again' }

    it('is installed all the same, with its own access and installer, and says what is wrong', async () => {
      w.publish(PLUGIN)
      const { accessKeyId } = await pasteKey()
      const { operationId } = await stage()
      w.updater.report(operationId, { ...switched, id: PLUGIN })
      built('1.0.0')
      await settleCoreOperations()
      expect(row()).toMatchObject({
        version: '1.0.0', access: 'private', accessKeyId, installedByUserId: 'root-1', installedAt: NOW, operation: null, operationId: null,
      })
      expect(audits()[1]).toMatchObject({ action: 'core_plugin.failed', after: { installed: true, reason: switched.reason } })
      expect(audits()).toHaveLength(2)
      expect(await lastEnd(PLUGIN)).toMatchObject({ reason: switched.reason })
      expect(await coreOperationRefusal()).toBeNull()
    })

    it('keeps where it came from until a webapp built with it runs', async () => {
      w.publish(PLUGIN, { access: 'public' })
      const { operationId } = await stage()
      w.updater.report(operationId, switched)
      await settleCoreOperations()
      expect(row()).toMatchObject({ version: null, access: 'public', source: REPOSITORY, operation: null })
      built('1.0.0')
      await settleCoreOperations()
      expect(row()).toMatchObject({ version: '1.0.0', access: 'public', installedByUserId: 'root-1' })
    })

    it('is kept too when the updater was done and this webapp is still the old one', async () => {
      w.publish(PLUGIN, { access: 'public' })
      const { operationId } = await stage()
      w.updater.report(operationId, { state: 'done' })
      await settleCoreOperations()
      expect(row()).toMatchObject({ version: null, access: 'public' })
    })
  })

  it('is not called done by a webapp that was built without the plugin', async () => {
    seedInstalled()
    built('1.0.0')
    const { operationId } = await stage('1.1.0')
    w.updater.report(operationId, { state: 'done' })
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.0.0' })
    expect(audits()[1]).toMatchObject({ action: 'core_plugin.failed', after: { reason: expect.stringContaining('./redamon.sh up') } })
  })

  it('placed by an update of RedAmon waits for the webapp that update builds, and holds no work back', async () => {
    seedInstalled()
    built('1.0.0')
    const { operationId } = await stage('1.1.0')
    w.updater.report(operationId, { state: 'done', switched: true, placed: true })
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.0.0', operation: 'update' })
    expect(audits()).toHaveLength(1)
    built('1.1.0')
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.1.0', installedByUserId: 'root-1', operation: null })
    expect(audits()).toHaveLength(1)
  })

  it('is stuck after 30 minutes without news, stays until Root decides but holds no work back, and can be retried', async () => {
    seedInstalled()
    const { operationId } = await stage('1.1.0')
    w.updater.report(operationId, { step: 'building agent' })
    later(STUCK_AFTER_MS)
    expect(await operationView((await liveOperation())!)).toMatchObject({ state: 'running' })
    expect(await coreOperationRefusal()).not.toBeNull()
    later(1)
    await settleCoreOperations()
    expect(await operationView((await liveOperation())!)).toMatchObject({ state: 'stuck' })
    expect(await coreOperationRefusal()).toBeNull()
    w.updater.report(operationId, { step: 'building webapp', updatedAt: at.toISOString() })
    expect(await coreOperationRefusal()).not.toBeNull()
    later(STUCK_AFTER_MS + 1)

    const again = await stage('1.1.0')
    expect(again.operationId).not.toBe(operationId)
    expect(audits().map((a) => a.action)).toEqual(['core_plugin.update', 'core_plugin.failed', 'core_plugin.update'])
    expect(Object.keys(w.staged())).toEqual([again.operationId])
  })

  it('is given up by Root when nothing carries it out, and not while the updater is at work', async () => {
    seedInstalled()
    const { operationId } = await stage('1.1.0')
    w.updater.report(operationId, {})
    expect(await giveUpCoreOperation({ proof: await prove(), pluginId: PLUGIN })).toBe(false)
    later(STUCK_AFTER_MS + 1)
    expect(await giveUpCoreOperation({ proof: await prove(), pluginId: PLUGIN })).toBe(true)
    expect(await coreOperationRefusal()).toBeNull()
    expect(audits()[1]).toMatchObject({ action: 'core_plugin.failed', actorId: 'root-1', after: { reason: 'given up' } })
    expect(w.staged()).toEqual({})
  })

  it('keeps what a cut-off first install had already put in place, given up or replaced', async () => {
    w.publish(PLUGIN, { access: 'public' })
    const { operationId } = await stage()
    w.updater.report(operationId, { switched: true })
    later(STUCK_AFTER_MS + 1)
    expect(await giveUpCoreOperation({ proof: await prove(), pluginId: PLUGIN })).toBe(true)
    expect(row()).toMatchObject({ version: null, access: 'public', source: REPOSITORY, installedByUserId: 'root-1', operation: null })

    const second = await stage()
    w.updater.report(second.operationId, { switched: true })
    later(STUCK_AFTER_MS + 1)
    await stage()
    expect(audits().filter((a) => a.action === 'core_plugin.failed').map((a) => a.after)).toEqual([
      expect.objectContaining({ reason: 'given up', installed: true }), expect.objectContaining({ installed: true }),
    ])
  })

  it('ends when RedAmon restarted before the package was ready', async () => {
    seedInstalled()
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: {
      operation: 'update', operationId: 'a'.repeat(32), operationStartedAt: NOW, operationArgs: { version: '1.1.0', handedOver: false },
    } })
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.0.0', operation: null })
    expect(audits()).toEqual([])
  })

  it('keeps a refused downgrade for a day, for the command that allows it, and no longer than the next operation', async () => {
    seedInstalled()
    const { operationId } = await stage('1.0.0')
    w.updater.report(operationId, { state: 'failed', reason: 'older', code: 'downgrade' })
    await settleCoreOperations()
    expect(Object.keys(w.staged())).toEqual([operationId])
    const next = await stage('1.1.0')
    expect(Object.keys(w.staged())).toEqual([next.operationId])
  })

  it('deletes that refused downgrade after a day', async () => {
    seedInstalled()
    const { operationId } = await stage('1.0.0')
    w.updater.report(operationId, { state: 'failed', reason: 'older', code: 'downgrade', finishedAt: NOW.toISOString() })
    later(24 * 3_600_000 - 1)
    await settleCoreOperations()
    expect(Object.keys(w.staged())).toEqual([operationId])
    later(1)
    await settleCoreOperations()
    expect(w.staged()).toEqual({})
  })
})

describe('what the command line installed', () => {
  it('stops new work while it runs, and no longer once it was cut off', async () => {
    const id = 'c'.repeat(32)
    w.updater.report(id, { step: 'building agent' })
    expect(await coreOperationRefusal()).toMatchObject({ code: 'core_plugin_operation' })
    later(3 * 60_000)
    expect(await coreOperationRefusal()).toBeNull()
    w.updater.report(id, { updatedAt: at.toISOString() })
    expect(await coreOperationRefusal()).not.toBeNull()
    w.updater.report(id, { updatedAt: at.toISOString(), state: 'done' })
    expect(await coreOperationRefusal()).toBeNull()
  })

  it('is recorded once the webapp built with it asks', async () => {
    built('1.0.0', { signer: 'dev:mine', source: null })
    await settleCoreOperations()
    await settleCoreOperations()
    expect(row()).toMatchObject({ version: '1.0.0', signer: 'dev:mine', source: null, access: 'public', installedByUserId: null })
    expect(audits()).toEqual([expect.objectContaining({
      action: 'core_plugin.apply', actorId: null, source: 'system',
      after: expect.objectContaining({ version: '1.0.0', signer: 'dev:mine', devKey: true }),
    })])
  })

  it('gets its list of what it owns when the row is older than that', async () => {
    const facts = { version: '1.0.0', archiveSha256: w.sha256Of(PLUGIN, '1.0.0'), treeSha256: 't'.repeat(64), signer: 'core', source: REPOSITORY }
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, access: 'private', ...facts }])
    built('1.0.0', { owns: { graphLabels: ['ExampleNode'] } })
    await settleCoreOperations()
    expect(row()).toMatchObject({ owns: { graphLabels: ['ExampleNode'] } })
  })

  it('counts as private when nothing here knows its repository', async () => {
    built('1.0.0')
    await settleCoreOperations()
    expect(row()).toMatchObject({ source: REPOSITORY, access: 'private', accessKeyId: null })
  })

  it('keeps the access of a plugin that was removed and comes back', async () => {
    db.seed('corePluginInstall', [{ pluginId: PLUGIN, version: '1.0.0', source: REPOSITORY, access: 'private', endDate: NOW, removedAt: NOW }])
    built('1.1.0')
    await settleCoreOperations()
    expect(row()).toMatchObject({ version: '1.1.0', removedAt: null, access: 'private', endDate: NOW })
  })
})
