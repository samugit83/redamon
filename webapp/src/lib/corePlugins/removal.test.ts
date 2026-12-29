/**
 * Taking a Core plugin off this RedAmon: what stays after each of the two ways, who may ask, and how
 * the removal ends, whichever process sees the end.
 *
 * @vitest-environment node
 */
import { readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  record: { CORE_RECORD: null as unknown },
  refusal: vi.fn(),
  deleteOwnedData: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('./server.generated', () => h.record)
vi.mock('./activeWork', () => ({ workRefusal: h.refusal }))
vi.mock('./dataDeletion', async (original) => ({
  DataDeletionFailed: (await original<typeof import('./dataDeletion')>()).DataDeletionFailed,
  coreSchema: async () => '/// owner: core-plugin example\nmodel ExampleRun {\n  id String @id\n}\n',
  deleteOwnedData: h.deleteOwnedData,
}))

import { PLUGIN } from '@/lib/plugins/__testing__/accessWorld'
import { createFakePrisma, type FakePrisma, type Row } from '@/lib/plugins/__testing__/fakePrisma'
import { setNowForTests } from '@/lib/plugins/clock'
import { GET, POST } from '@/app/api/internal/core-plugins/delete-data/route'
import { POST as settleRoute } from '@/app/api/internal/core-plugins/settle/route'
import { startCoreWorld, type CoreWorld } from './__testing__/coreWorld'
import { DataDeletionFailed } from './dataDeletion'
import { coreOperationRefusal } from './maintenance'
import { STUCK_AFTER_MS, giveUpOperation, liveOperation, settleCoreOperations } from './operation'
import { ownsOfOthers } from './ownsOfOthers'
import { removableData, removeCorePlugin, removeCorePluginAndData } from './removal'
import { proveHost, type RootProof } from './rootProof'

const NOW = new Date('2027-01-02T03:04:05Z')
const DAY = 24 * 3_600_000
const KEY = 'internal-key-for-test'
const OWNS = { models: ['ExampleRun'], graphLabels: ['ExampleNode'] }
const DELETED = { graphNodes: 4, savedVersions: 5, rows: 3, paths: 2, logGroups: 1 }

let db: FakePrisma
let w: CoreWorld
let at: Date

const host = () => proveHost(new NextRequest('http://localhost/x', { headers: { 'x-internal-key': KEY } })) as RootProof
const refusal = (p: Promise<unknown>) => p.then(() => { throw new Error('it was not refused') }, (e: unknown) => e as Error & { code?: string })
const row = (id = PLUGIN) => db.rows('corePluginInstall').find((r) => r.pluginId === id)!
const audits = () => db.rows('auditLog').map((a) => a.action)
const keys = () => db.rows('pluginAccessKey').map((k) => k.id)
const plugin = (change: Row = {}) => ({
  pluginId: PLUGIN, version: '1.0.0', archiveSha256: 'a'.repeat(64), treeSha256: 't'.repeat(64), signer: 'core', installedAt: new Date(NOW.getTime() - DAY),
  source: 'redamon-dist/redamon-dist-example', access: 'private', accessKeyId: 'k-own', endDate: NOW, owns: OWNS, ...change,
})
const builtWith = (...ids: string[]) => {
  h.record.CORE_RECORD = { sha256: 'r', plugins: ids.map((id) => ({
    id, version: '1.0.0', archiveSha256: 'a'.repeat(64), treeSha256: 't'.repeat(64), signer: 'core', source: null, features: [], alwaysAvailable: [], owns: OWNS,
  })) }
}

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.refusal.mockReset().mockResolvedValue(null)
  h.deleteOwnedData.mockReset().mockResolvedValue(DELETED)
  vi.stubEnv('INTERNAL_API_KEY', KEY)
  w = await startCoreWorld(NOW)
  at = NOW
  setNowForTests(() => at)
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  db.seed('corePluginInstall', [plugin()])
  db.seed('pluginAccessKey', [{ id: 'k-own', pastedForPluginId: PLUGIN }, { id: 'k-older', pastedForPluginId: PLUGIN }, { id: 'k-other', pastedForPluginId: 'other' }])
  builtWith(PLUGIN)
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

const removed = (operationId: string, facts: object = {}) => {
  w.updater.report(operationId, { op: 'remove', id: PLUGIN, state: 'done', ...facts })
  h.record.CORE_RECORD = null
}

describe('Remove', () => {
  it('asks the updater, deletes nothing, and keeps the key', async () => {
    const { operationId, version, deleted } = await removeCorePlugin({ proof: host(), pluginId: PLUGIN })
    expect([version, deleted]).toEqual(['1.0.0', null])
    expect(w.staged()).toEqual({ [operationId]: ['request.json'] })
    expect(w.request(operationId)).toEqual({ op: 'remove', id: PLUGIN, deleteData: false })
    expect(statSync(path.join(w.staging, operationId)).mode & 0o777).toBe(0o755)
    expect(await coreOperationRefusal()).toMatchObject({ code: 'core_plugin_operation' })
    expect(row()).toMatchObject({ removedAt: null, operation: 'remove' })

    removed(operationId)
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ version: '1.0.0', removedAt: NOW, dataDeletedAt: null, owns: OWNS, accessKeyId: 'k-own', endDate: NOW, operation: null, operationId: null })
    expect(h.deleteOwnedData).not.toHaveBeenCalled()
    expect(keys()).toEqual(['k-own', 'k-older', 'k-other'])
    expect(w.staged()).toEqual({})
    expect(db.rows('auditLog')).toEqual([expect.objectContaining({
      action: 'core_plugin.remove', targetId: PLUGIN, actorId: null, source: 'system', before: { version: '1.0.0', removed: false }, after: { dataKept: true },
    })])
  })

  it('is refused while work runs, also when that began after the first look', async () => {
    const busy = { code: 'work_running', message: 'Stop what is running first: a scan on Acme.', work: ['a scan on Acme'] }
    h.refusal.mockResolvedValueOnce(busy)
    expect(await refusal(removeCorePlugin({ proof: host(), pluginId: PLUGIN }))).toMatchObject(busy)
    h.refusal.mockResolvedValueOnce(null).mockResolvedValueOnce(busy)
    expect(await refusal(removeCorePluginAndData({ proof: host(), pluginId: PLUGIN, typedId: PLUGIN }))).toMatchObject(busy)
    expect(h.deleteOwnedData).not.toHaveBeenCalled()
    expect(row()).toMatchObject({ removedAt: null, operation: null })
    expect([audits(), w.staged()]).toEqual([[], {}])
    expect(h.refusal).toHaveBeenCalledWith('Removing', 'removed')
  })

  it('needs a proof, once, and a plugin that is there', async () => {
    await expect(removeCorePlugin({ proof: { actor: { actorId: 'x', onBehalfOfUserId: null, actorEmail: null } }, pluginId: PLUGIN })).rejects.toThrow(/fresh proof/)
    const proof = host()
    await refusal(removeCorePlugin({ proof, pluginId: 'ghost' }))
    db.seed('corePluginInstall', [plugin({ pluginId: 'gone', removedAt: NOW }), plugin({ pluginId: 'never', version: null })])
    for (const id of ['ghost', 'gone', 'never']) expect((await refusal(removeCorePlugin({ proof: host(), pluginId: id }))).code).toBe('not_installed')
    expect(audits()).toEqual([])
  })

  it('is not called done by a webapp that was built with the plugin', async () => {
    const { operationId } = await removeCorePlugin({ proof: host(), pluginId: PLUGIN })
    w.updater.report(operationId, { state: 'done', op: 'remove', id: PLUGIN })
    expect(await coreOperationRefusal()).toBeNull()
    expect(row()).toMatchObject({ removedAt: null, operation: null })
    expect(db.rows('auditLog')[1]).toMatchObject({ action: 'core_plugin.failed', after: { reason: expect.stringMatching(/built with it: run .\/redamon.sh up/) } })
    // ... and is recorded by the one that was built without it.
    h.record.CORE_RECORD = null
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: NOW })
  })

  it('that failed leaves the plugin, and one that failed after the switch does not', async () => {
    const first = await removeCorePlugin({ proof: host(), pluginId: PLUGIN })
    w.updater.report(first.operationId, { op: 'remove', id: PLUGIN, state: 'failed', reason: 'no room. Nothing was changed' })
    await settleCoreOperations()
    expect(row()).toMatchObject({ version: '1.0.0', removedAt: null, operation: null })
    const second = await removeCorePlugin({ proof: host(), pluginId: PLUGIN })
    removed(second.operationId, { state: 'failed', switched: true, reason: 'removed, but agent did not start again' })
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: NOW, operation: null })
    expect(audits()).toEqual(['core_plugin.remove', 'core_plugin.failed', 'core_plugin.remove', 'core_plugin.failed'])
    expect(db.rows('auditLog')[3].after).toMatchObject({ removed: true, operation: 'remove' })
  })

  it('leaves room for the plugin to come back as it was', async () => {
    const { operationId } = await removeCorePlugin({ proof: host(), pluginId: PLUGIN })
    removed(operationId)
    await settleCoreOperations()
    builtWith(PLUGIN)
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: null, removedByUserId: null, dataDeletedAt: null, owns: OWNS, accessKeyId: 'k-own' })
  })
})

describe('Remove and delete its data', () => {
  const ask = (typedId = PLUGIN) => removeCorePluginAndData({ proof: host(), pluginId: PLUGIN, typedId })

  it('reaches what only an older version called its own, until that is deleted', async () => {
    const next = { ...(h.record.CORE_RECORD as { plugins: Row[] }).plugins[0], version: '2.0.0', archiveSha256: 'c'.repeat(64) }
    h.record.CORE_RECORD = { sha256: 'r2', plugins: [{ ...next, owns: { graphLabels: ['ExampleNew'], logGroups: ['example'] } }] }
    await settleCoreOperations()
    expect(row()).toMatchObject({ version: '2.0.0', owns: { ...OWNS, graphLabels: ['ExampleNode', 'ExampleNew'], logGroups: ['example'] } })

    const { operationId } = await ask()
    expect(h.deleteOwnedData).toHaveBeenCalledWith(row().owns)
    removed(operationId)
    await settleCoreOperations()
    h.record.CORE_RECORD = { sha256: 'r3', plugins: [{ ...next, owns: { logGroups: ['example'] } }] }
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: null, dataDeletedAt: null, owns: { logGroups: ['example'] } })
  })

  it('can hold more than one manifest may name, once several versions named it', async () => {
    const groups = (first: string) => Array.from({ length: 20 }, (_, n) => `example_${first}${n}`)
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { owns: { logGroups: groups('a') } } })
    const [older] = (h.record.CORE_RECORD as { plugins: Row[] }).plugins
    h.record.CORE_RECORD = { sha256: 'r2', plugins: [{ ...older, version: '2.0.0', archiveSha256: 'c'.repeat(64), owns: { logGroups: groups('b') } }] }
    await settleCoreOperations()
    await settleCoreOperations()
    expect(await ownsOfOthers('another-plugin')).toEqual({ [PLUGIN]: { logGroups: [...groups('a'), ...groups('b')] } })
    await ask()
    expect(h.deleteOwnedData).toHaveBeenCalledWith({ logGroups: [...groups('a'), ...groups('b')] })
  })

  it.each([
    ['placed by an update of RedAmon that still builds', { state: 'done', switched: true, placed: true }],
    ['left by an updater that is off', null],
  ])('holds new work back until it ends, also when %s: what the plugin wrote now would stay', async (_why, facts) => {
    const { operationId } = await ask()
    if (facts) removed(operationId, facts)
    if (facts) builtWith(PLUGIN)
    at = new Date(at.getTime() + STUCK_AFTER_MS + 1)
    expect(await coreOperationRefusal()).toMatchObject({ code: 'core_plugin_operation' })
    expect(row()).toMatchObject({ operation: 'remove_and_delete_data', dataDeletedAt: null })
    expect(await giveUpOperation(PLUGIN, { actorId: 'root-1', onBehalfOfUserId: null, actorEmail: null })).toBe(true)
    expect(await coreOperationRefusal()).toBeNull()
  })

  it('passes over a table that RedAmon no longer has', async () => {
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { owns: { ...OWNS, models: ['ExampleGone', 'ExampleRun'], columnResets: [{ model: 'Project', column: 'gone' }] } } })
    expect((await removableData(PLUGIN)).owns).toEqual({ ...OWNS, columnResets: [] })
    await ask()
    expect(h.deleteOwnedData).toHaveBeenCalledWith({ ...OWNS, columnResets: [] })
  })

  it('records it, deletes, asks the updater for the rest, and forgets the keys and what people were shown', async () => {
    db.seed('corePluginUserNotice', [{ userId: 'u1', pluginId: PLUGIN }, { userId: 'u1', pluginId: 'other' }])
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { gettingStartedShownAt: NOW, restoredAt: NOW } })
    let recordedFirst: unknown[] = []
    h.deleteOwnedData.mockImplementation(async () => { recordedFirst = audits(); expect(Object.keys(w.staged())).toEqual([]); return DELETED })
    const { operationId, deleted } = await ask()
    expect(recordedFirst).toEqual(['core_plugin.remove_and_delete_data'])
    expect(deleted).toEqual(DELETED)
    expect(h.deleteOwnedData).toHaveBeenCalledExactlyOnceWith(OWNS)
    expect(w.request(operationId)).toEqual({ op: 'remove', id: PLUGIN, deleteData: true })
    removed(operationId)
    await settleCoreOperations()
    expect(row()).toMatchObject({ version: '1.0.0', removedAt: NOW, dataDeletedAt: NOW, accessKeyId: null, endDate: null, operation: null, gettingStartedShownAt: null, restoredAt: null })
    expect(keys()).toEqual(['k-other'])
    expect(db.rows('corePluginUserNotice').map((n) => n.pluginId)).toEqual(['other'])
    expect(db.rows('auditLog')).toEqual([expect.objectContaining({ action: 'core_plugin.remove_and_delete_data', after: { owns: OWNS } })])
  })

  it('leaves a key that another plugin uses', async () => {
    db.seed('corePluginInstall', [plugin({ pluginId: 'second', owns: {} })])
    const { operationId } = await ask()
    removed(operationId)
    await liveOperation()
    expect(row()).toMatchObject({ accessKeyId: null })
    expect(row('second')).toMatchObject({ accessKeyId: 'k-own' })
    expect(keys()).toEqual(['k-own', 'k-other'])
  })

  it.each(['', 'exampl', 'EXAMPLE', ` ${PLUGIN}`])('is refused when %j was typed', async (typed) => {
    expect((await refusal(ask(typed))).code).toBe('wrong_id')
    expect(h.deleteOwnedData).not.toHaveBeenCalled()
    expect(audits()).toEqual([])
  })

  it('is refused when the list names what is not the plugin’s any more', async () => {
    db.seed('corePluginInstall', [plugin({ pluginId: 'second', removedAt: NOW, owns: { graphLabels: ['ExampleNode'] } })])
    expect(await refusal(ask())).toMatchObject({ code: 'not_its_own', message: expect.stringContaining('ExampleNode, a label of second. Nothing was deleted') })
    await db.corePluginInstall.update({ where: { pluginId: 'second' }, data: { dataDeletedAt: NOW } })
    await ask()
    expect(h.deleteOwnedData).toHaveBeenCalledOnce()
  })

  it('that stopped half-way leaves the plugin installed, is on record, and is completed by a second one', async () => {
    h.deleteOwnedData.mockRejectedValueOnce(new DataDeletionFailed('its tables and settings'))
    expect((await refusal(ask())).message).toContain('its tables and settings')
    expect(row()).toMatchObject({ removedAt: null, dataDeletedAt: null, operation: null, accessKeyId: 'k-own' })
    expect(w.staged()).toEqual({})
    expect(await coreOperationRefusal()).toBeNull()
    expect(audits()).toEqual(['core_plugin.remove_and_delete_data', 'core_plugin.data_deletion_failed'])
    expect(db.rows('auditLog')[1].after).toMatchObject({ reason: 'not everything was deleted: its tables and settings' })
    await ask()
    expect(h.deleteOwnedData).toHaveBeenCalledTimes(2)
  })

  it('is on record too when RedAmon stopped in the middle of deleting', async () => {
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: {
      operation: 'remove_and_delete_data', operationId: 'a'.repeat(32), operationStartedAt: NOW, operationArgs: { version: '1.0.0', handedOver: false, deleting: true },
    } })
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: null, operation: null })
    expect(audits()).toEqual(['core_plugin.data_deletion_failed'])
  })

  it('also deletes what a plugin removed before had kept, and only once', async () => {
    const before = new Date(NOW.getTime() - DAY)
    await db.corePluginInstall.update({ where: { pluginId: PLUGIN }, data: { removedAt: before, removedByUserId: 'root-1' } })
    h.record.CORE_RECORD = null
    expect(await removableData(PLUGIN)).toEqual({ pluginId: PLUGIN, version: '1.0.0', removed: true, owns: OWNS })
    const { operationId } = await ask()
    removed(operationId)
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: before, removedByUserId: 'root-1', dataDeletedAt: NOW })
    expect((await refusal(ask())).code).toBe('nothing_left')
    expect((await refusal(removableData(PLUGIN))).code).toBe('nothing_left')
  })

  it('can be asked for again when the updater left a volume behind', async () => {
    const { operationId } = await ask()
    removed(operationId, { state: 'failed', switched: true, reason: 'removed, but the volume example-data is still here' })
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: NOW, dataDeletedAt: null, accessKeyId: 'k-own' })
    await ask()
  })

  it('given up while the updater is silent keeps what is true', async () => {
    const { operationId } = await ask()
    removed(operationId, { state: 'running', switched: true })
    at = new Date(at.getTime() + STUCK_AFTER_MS + 1)
    expect(await giveUpOperation(PLUGIN, { actorId: 'root-1', onBehalfOfUserId: null, actorEmail: null })).toBe(true)
    expect(row()).toMatchObject({ removedAt: at, dataDeletedAt: null, operation: null })
  })
})

describe('what the command line removed', () => {
  const report = (facts: object) => w.updater.report('c'.repeat(32), { op: 'remove', id: PLUGIN, state: 'done', ...facts })

  it('is recorded once by the webapp that was built without it', async () => {
    report({})
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: null })
    h.record.CORE_RECORD = null
    await settleCoreOperations()
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: NOW, removedByUserId: null, accessKeyId: 'k-own' })
    expect(db.rows('auditLog')).toEqual([expect.objectContaining({ action: 'core_plugin.remove', actorId: null, source: 'system' })])
  })

  it.each([
    ['nothing says that it was removed', null],
    ['the updater’s last word is an installation', { op: 'install' }],
    ['the removal failed', { state: 'failed', reason: 'no' }],
    ['the removal was before this installation', { startedAt: new Date(NOW.getTime() - 2 * DAY).toISOString() }],
  ])('is not taken for granted when %s', async (_why, facts) => {
    if (facts) report(facts)
    h.record.CORE_RECORD = null
    await settleCoreOperations()
    expect(row()).toMatchObject({ removedAt: null })
    expect(audits()).toEqual([])
  })
})

describe('the route that records what the command line did', () => {
  const settle = (headers: Record<string, string>) =>
    settleRoute(new NextRequest('http://localhost/api/internal/core-plugins/settle', { method: 'POST', headers }))

  it('records it at once, for the internal key only', async () => {
    w.updater.report('c'.repeat(32), { op: 'remove', id: PLUGIN, state: 'done' })
    h.record.CORE_RECORD = null
    for (const headers of [{}, { 'x-internal-key': 'x' }, { cookie: 'redamon-auth=x' }] as Record<string, string>[]) expect((await settle(headers)).status).toBe(401)
    expect(row()).toMatchObject({ removedAt: null })
    expect((await settle({ 'x-internal-key': KEY })).status).toBe(200)
    expect(row()).toMatchObject({ removedAt: NOW })
  })
})

describe('the route of ./redamon.sh core-plugin remove --delete-data', () => {
  const URL = 'http://localhost/api/internal/core-plugins/delete-data'
  const post = (body: unknown, headers: Record<string, string> = { 'x-internal-key': KEY }) =>
    POST(new NextRequest(URL, { method: 'POST', headers, body: JSON.stringify(body) }))
  const get = (id: string, headers: Record<string, string> = { 'x-internal-key': KEY }) => GET(new NextRequest(`${URL}?pluginId=${id}`, { headers }))

  it.each([['no key', {}], ['another key', { 'x-internal-key': 'x' }], ['a session', { cookie: 'redamon-auth=x' }]])('refuses %s', async (_what, headers) => {
    for (const answer of [await post({ pluginId: PLUGIN, typedId: PLUGIN }, headers), await get(PLUGIN, headers)]) expect(answer.status).toBe(401)
    expect(h.deleteOwnedData).not.toHaveBeenCalled()
  })

  it('says what would be deleted, then deletes it for the id typed again', async () => {
    expect(await (await get(PLUGIN)).json()).toEqual({ pluginId: PLUGIN, version: '1.0.0', removed: false, owns: OWNS })
    const wrong = await post({ pluginId: PLUGIN, typedId: 'yes' })
    expect([wrong.status, (await wrong.json()).code]).toEqual([409, 'wrong_id'])
    const answer = await post({ pluginId: PLUGIN, typedId: PLUGIN })
    expect([answer.status, await answer.json()]).toEqual([202, expect.objectContaining({ deleted: DELETED })])
    const again = await post({ pluginId: PLUGIN, typedId: PLUGIN })
    expect([again.status, (await again.json()).code]).toEqual([409, 'core_plugin_operation'])
  })

  it.each([[{}], [{ pluginId: '../x', typedId: '../x' }], [{ pluginId: PLUGIN }], [{ pluginId: PLUGIN, typedId: PLUGIN, force: true }], [null]])('refuses %j', async (body) => {
    expect((await post(body)).status).toBe(400)
  })

  it('says what is left when a step failed', async () => {
    h.deleteOwnedData.mockRejectedValue(new DataDeletionFailed('3 ExampleNode nodes in the graph'))
    const answer = await post({ pluginId: PLUGIN, typedId: PLUGIN })
    expect([answer.status, (await answer.json()).error]).toEqual([500, expect.stringContaining('3 ExampleNode nodes in the graph')])
  })
})

it('is reached from the route of Root, the host command, and nowhere else', () => {
  const src = path.join(process.cwd(), 'src')
  const callers = (readdirSync(src, { recursive: true }) as string[])
    .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && !f.endsWith(path.join('corePlugins', 'removal.ts')))
    .filter((f) => /removeCorePlugin(AndData)?\b|deleteOwnedData\b/.test(readFileSync(path.join(src, f), 'utf8')))
  expect(callers.sort()).toEqual([
    'app/api/core-plugins/[pluginId]/remove/route.ts', 'app/api/internal/core-plugins/delete-data/route.ts', 'lib/corePlugins/dataDeletion.ts',
  ])
})
