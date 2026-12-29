/**
 * Pasting an access key: what is refused before anything is stored, what is stored, and which
 * installed plugins move to the new key.
 *
 * @vitest-environment node
 */
import { writeFileSync } from 'node:fs'
import { inspect } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))

import { OTHER, PLUGIN, accessKey, repositoryOf, startAccessWorld, type AccessWorld } from '../__testing__/accessWorld'
import { createFakePrisma, type FakePrisma, type Row } from '../__testing__/fakePrisma'
import { setNowForTests } from '../clock'
import { readAccessToken } from './keyStore'
import { AccessKeyRefused, storeAccessKey } from './pasteKey'

const NOW = new Date('2027-01-02T03:04:05Z')
const END = '2027-03-25 18:00:00 UTC'
const LATER = '2027-09-25 18:00:00 UTC'
const ADMIN = { actorId: 'admin-1', onBehalfOfUserId: null, actorEmail: 'admin@example.com' }

let db: FakePrisma
let w: AccessWorld

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  w = await startAccessWorld(NOW)
  setNowForTests(() => NOW)
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
})
afterEach(async () => {
  setNowForTests(null)
  vi.restoreAllMocks()
  await w.close()
})

const paste = (key: unknown, pluginId = PLUGIN) => storeAccessKey({ pluginId, accessKey: key, actor: ADMIN }, w.github.deps)
const refusal = (key: unknown, pluginId = PLUGIN) =>
  paste(key, pluginId).then(() => { throw new Error('it was stored') }, (e: unknown) => e as AccessKeyRefused)
const install = (pluginId: string, row: Row = {}) =>
  db.seed('corePluginInstall', [{ pluginId, source: repositoryOf(pluginId), access: 'private', ...row }])
const installed = (pluginId: string) => db.rows('corePluginInstall').find((r) => r.pluginId === pluginId)!

describe('a key that is not stored', () => {
  it.each([
    ['is malformed', () => 'github_pat_alone', 'prefix'],
    ['names a repository of another owner', () => {
      const { token } = w.issue('a', END, PLUGIN)
      return `rdmk1.${Buffer.from('{"r":["someone/redamon-dist-example"]}').toString('base64url')}.${token}`
    }, 'owner'],
    ['opens another plugin', () => w.issue('a', END, OTHER).key, 'other_plugin'],
    ['GitHub refuses', () => accessKey(w.issue('a', END, OTHER).token, PLUGIN), 'not_accepted'],
    ['opens only some of the repositories it names', () => accessKey(w.issue('a', END, PLUGIN).token, PLUGIN, OTHER), 'not_accepted'],
    ['has no end date', () => w.issue('a', null, PLUGIN).key, 'no_end_date'],
    ['has an end date nobody can read', () => w.issue('a', 'one day', PLUGIN).key, 'not_checked'],
  ])('because it %s', async (_why, key, code) => {
    expect((await refusal(key())).code).toBe(code)
    expect(db.rows('pluginAccessKey')).toEqual([])
    expect(db.rows('auditLog')).toEqual([])
  })

  it.each([[{ status: 403 }], [{ status: 429 }], [{ status: 500 }], ['offline' as const]])('because GitHub gave no answer: %j', async (outage) => {
    const { key } = w.issue('a', END, PLUGIN)
    w.github.outage = outage
    expect(await refusal(key)).toMatchObject({ code: 'not_checked', reason: expect.stringMatching(/^(http_\d+|network_error)$/) })
    expect(db.rows('pluginAccessKey')).toEqual([])
  })

  it("because the vault's key file is missing or wrong, and GitHub is not asked", async () => {
    const { key } = w.issue('a', END, PLUGIN)
    writeFileSync(w.vault.file, 'not a key')
    expect(await refusal(key)).toMatchObject({ name: 'AccessKeyRefused', code: 'vault_unavailable', reason: 'vault_key_invalid' })
    w.vault.remove()
    expect(await refusal(key)).toMatchObject({ name: 'AccessKeyRefused', code: 'vault_unavailable', reason: 'vault_key_missing' })
    expect(w.github.requests).toEqual([])
  })

  it('is never repeated in the refusal', async () => {
    const { key, token } = w.issue('a', null, PLUGIN)
    for (const e of [await refusal(key), await refusal(`${key}!`), await refusal(accessKey(token, OTHER))]) {
      expect(inspect(e, { depth: 9, showHidden: true })).not.toContain(token)
    }
  })
})

describe('a key that is stored', () => {
  it('is encrypted, with its end date and an audit row that does not hold it', async () => {
    const { key, token } = w.issue('a', END, PLUGIN)
    const stored = await paste(key)
    expect(stored).toEqual({
      accessKeyId: expect.any(String), repositories: [repositoryOf(PLUGIN)], endDate: new Date('2027-03-25T18:00:00Z'), pluginIds: [],
    })
    const [row] = db.rows('pluginAccessKey')
    expect(row).toMatchObject({ id: stored.accessKeyId, pastedForPluginId: PLUGIN, sources: [repositoryOf(PLUGIN)], createdByUserId: 'admin-1' })
    expect(Object.values(row).some((v) => Buffer.from(v instanceof Uint8Array ? v : String(v)).includes(token))).toBe(false)
    expect(db.rows('auditLog')).toEqual([expect.objectContaining({
      action: 'plugin.access_key_stored', actorId: 'admin-1', targetType: 'plugin', targetId: PLUGIN, source: 'admin',
      after: { repositories: [repositoryOf(PLUGIN)], endDate: '2027-03-25T18:00:00.000Z', plugins: [] },
    })])
    expect(await readAccessToken({ accessKeyId: stored.accessKeyId, repository: repositoryOf(PLUGIN) })).toBe(token)
    const printed = [console.info, console.warn, console.error].flatMap((f) => vi.mocked(f).mock.calls)
    expect(JSON.stringify([stored, printed, db.rows('auditLog'), db.rawCalls])).not.toContain(token)
  })

  it('gives its plugin access again at once, and the key it replaces is deleted', async () => {
    const first = await paste(w.issue('a', END, PLUGIN).key)
    install(PLUGIN, {
      accessKeyId: first.accessKeyId, endDate: first.endDate, lastCheckResult: 'ended', latestSeenAt: new Date('2027-01-03T00:00:00Z'),
      accessEndedAt: new Date('2026-12-01T00:00:00Z'), lockedAt: new Date('2026-12-15T00:00:00Z'),
    })
    const second = await paste(w.issue('b', LATER, PLUGIN).key)
    expect(second.pluginIds).toEqual([PLUGIN])
    expect(installed(PLUGIN)).toMatchObject({
      accessKeyId: second.accessKeyId, endDate: new Date('2027-09-25T18:00:00Z'), lastCheckAt: NOW, lastCheckResult: 'ok',
      accessEndedAt: null, lockedAt: null, restoredAt: NOW,
      // GitHub's clock never goes back, whatever this answer's was.
      latestSeenAt: new Date('2027-01-03T00:00:00Z'),
    })
    expect(db.rows('pluginAccessKey').map((r) => r.id)).toEqual([second.accessKeyId])
  })

  it('also opens another plugin it names, unless that would shorten its access', async () => {
    const own = await paste(w.issue('a', LATER, OTHER).key, OTHER)
    install(PLUGIN)
    install(OTHER, { accessKeyId: own.accessKeyId, endDate: own.endDate })
    const shorter = await paste(w.issue('b', END, PLUGIN, OTHER).key)
    expect(shorter.pluginIds).toEqual([PLUGIN])
    expect(installed(OTHER).accessKeyId).toBe(own.accessKeyId)

    db.tables.corePluginInstall.get(OTHER)!.accessEndedAt = NOW
    const both = await paste(w.issue('c', END, PLUGIN, OTHER).key)
    expect(both.pluginIds.sort()).toEqual([PLUGIN, OTHER])
    expect(db.rows('pluginAccessKey').map((r) => r.id)).toEqual([both.accessKeyId])
  })

  it('takes over another plugin it names when both end on the same day: the older one may be withdrawn', async () => {
    const leaked = await paste(w.issue('a', END, PLUGIN, OTHER).key)
    for (const id of [PLUGIN, OTHER]) install(id, { accessKeyId: leaked.accessKeyId, endDate: leaked.endDate })
    const reissued = await paste(w.issue('b', END, PLUGIN, OTHER).key)
    expect(installed(OTHER)).toMatchObject({ accessKeyId: reissued.accessKeyId, restoredAt: null })
    expect(db.rows('pluginAccessKey').map((r) => r.id)).toEqual([reissued.accessKeyId])
  })

  it('stays while another plugin still uses it', async () => {
    const both = await paste(w.issue('a', END, PLUGIN, OTHER).key)
    install(PLUGIN, { accessKeyId: both.accessKeyId, endDate: both.endDate })
    install(OTHER, { accessKeyId: both.accessKeyId, endDate: both.endDate })
    const own = await paste(w.issue('b', LATER, PLUGIN).key)
    expect(db.rows('pluginAccessKey').map((r) => r.id).sort()).toEqual([both.accessKeyId, own.accessKeyId].sort())
    expect(await readAccessToken({ accessKeyId: both.accessKeyId, repository: repositoryOf(OTHER) })).toContain('github_pat_')
  })

  it('is not stored when its audit row can not be written', async () => {
    const { key } = w.issue('a', END, PLUGIN)
    vi.spyOn(db.auditLog, 'create').mockRejectedValue(new Error('no table'))
    const transaction = db.$transaction
    vi.spyOn(db, '$transaction').mockImplementation((fn) => transaction((tx) => {
      tx.auditLog.create = async () => { throw new Error('no table') }
      return fn(tx)
    }))
    await expect(paste(key)).rejects.toThrow('no table')
    expect(db.rows('pluginAccessKey')).toEqual([])
  })
})

describe('reading a stored key', () => {
  it('is refused for a repository it does not name, for no such key, and for a row that was widened', async () => {
    const { accessKeyId } = await paste(w.issue('a', END, PLUGIN).key)
    const read = (id: string, plugin: string) => readAccessToken({ accessKeyId: id, repository: repositoryOf(plugin) })
    await expect(read(accessKeyId, OTHER)).rejects.toMatchObject({ code: 'vault_row_missing' })
    await expect(read('nope', PLUGIN)).rejects.toMatchObject({ code: 'vault_row_missing' })
    ;(db.tables.pluginAccessKey.get(accessKeyId)!.sources as string[]).push(repositoryOf(OTHER))
    await expect(read(accessKeyId, OTHER)).rejects.toMatchObject({ code: 'vault_decrypt_failed' })
  })
})
