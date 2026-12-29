/**
 * The daily check and what it leaves on record, end to end from a pasted key through the fake
 * GitHub: the design's "Access" group.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))

import { OTHER, PLUGIN, repositoryOf, startAccessWorld, type AccessWorld } from '../__testing__/accessWorld'
import { createFakePrisma, type FakePrisma, type Row } from '../__testing__/fakePrisma'
import { setNowForTests } from '../clock'
import { CHECK_EVERY_MS, RETRY_MS, accessTick, recordAccessHelp } from './accessCheck'
import { accessState, type AccessRecord } from './accessState'
import { storeAccessKey } from './pasteKey'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const START = new Date('2027-01-02T03:00:00Z')
const END = new Date('2027-03-25T18:00:00Z')
const STARTED_AT = new Date(START.getTime() - DAY)
const ADMIN = { actorId: 'admin-1', onBehalfOfUserId: null, actorEmail: null }

let db: FakePrisma
let w: AccessWorld
let clock: Date
let token: string

/** Moves this machine's clock and GitHub's together. */
function goTo(date: Date) {
  clock = date
  w.github.now = date
}
const row = (id = PLUGIN) => db.rows('corePluginInstall').find((r) => r.pluginId === id)!
const state = (id = PLUGIN) => accessState(row(id) as unknown as AccessRecord, clock).state
const tick = (deps: Parameters<typeof accessTick>[0] = {}) => accessTick({ startedAt: STARTED_AT, ...w.github.deps, ...deps })
const calls = () => w.github.requests.length

async function installWithKey(id: string, name: string, extra: Row = {}) {
  const issued = w.issue(name, '2027-03-25 18:00:00 UTC', id)
  const { accessKeyId, endDate } = await storeAccessKey({ pluginId: id, accessKey: issued.key, actor: ADMIN }, w.github.deps)
  db.seed('corePluginInstall', [{
    pluginId: id, source: repositoryOf(id), access: 'private', accessKeyId, endDate, lastCheckAt: clock, lastCheckResult: 'ok', latestSeenAt: clock, ...extra,
  }])
  return issued.token
}

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  w = await startAccessWorld(START)
  clock = START
  setNowForTests(() => clock)
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  token = await installWithKey(PLUGIN, 'a')
  w.github.requests.length = 0
})
afterEach(async () => {
  setNowForTests(null)
  vi.restoreAllMocks()
  await w.close()
})

describe('when a check is made', () => {
  it('once a day, and never in between', async () => {
    goTo(new Date(START.getTime() + CHECK_EVERY_MS - 1))
    expect(await tick()).toEqual({ checked: [], deferred: [] })
    expect(calls()).toBe(0)
    goTo(new Date(START.getTime() + CHECK_EVERY_MS))
    expect(await tick()).toEqual({ checked: [{ pluginId: PLUGIN, result: 'ok' }], deferred: [] })
    await tick()
    expect(calls()).toBe(1)
    expect(row().restoredAt).toBeNull()
  })

  it('once after each start of the webapp', async () => {
    goTo(new Date(START.getTime() + HOUR))
    await tick({ startedAt: new Date(START.getTime() + 1) })
    await tick({ startedAt: new Date(START.getTime() + 1) })
    expect(calls()).toBe(1)
  })

  it.each([503, 404])('again after an hour when GitHub answered %i', async (status) => {
    goTo(new Date(START.getTime() + DAY))
    w.github.outage = { status }
    await tick()
    goTo(new Date(clock.getTime() + RETRY_MS - 1))
    await tick()
    expect(calls()).toBe(1)
    goTo(new Date(clock.getTime() + 1))
    await tick()
    expect(calls()).toBe(2)
  })

  it('when the last one is dated in the future: this clock was wrong', async () => {
    db.tables.corePluginInstall.get(PLUGIN)!.lastCheckAt = new Date(START.getTime() + 300 * DAY)
    expect((await tick()).checked).toHaveLength(1)
  })

  it('not for a public, a removed or a locally built plugin', async () => {
    const old = { lastCheckAt: null, endDate: null, accessKeyId: null }
    db.seed('corePluginInstall', [
      { pluginId: 'open', source: repositoryOf('open'), access: 'public', ...old },
      { pluginId: 'gone', source: repositoryOf('gone'), access: 'private', removedAt: START, ...old },
      { pluginId: 'local', source: null, access: 'public', ...old },
    ])
    expect((await tick()).checked).toEqual([])
    expect(calls()).toBe(0)
  })

  it('one at least per tick, the longest unchecked first; the rest waits when no time is left', async () => {
    await installWithKey(OTHER, 'b', { lastCheckAt: new Date(START.getTime() - HOUR) })
    goTo(new Date(START.getTime() + 2 * DAY))
    expect(await tick({ timeLeft: () => false })).toEqual({ checked: [{ pluginId: OTHER, result: 'ok' }], deferred: [PLUGIN] })
    expect(await tick({ timeLeft: () => false })).toEqual({ checked: [{ pluginId: PLUGIN, result: 'ok' }], deferred: [] })
  })
})

describe('what a check leaves on record', () => {
  it('an answer: the end date and GitHub\'s clock, never this one\'s', async () => {
    clock = new Date(START.getTime() + 2 * DAY)
    w.github.now = new Date(START.getTime() + DAY)
    w.github.tokens[token].endsAt = '2027-03-26 18:00:00 UTC'
    await tick()
    expect(row()).toMatchObject({
      lastCheckAt: clock, lastCheckResult: 'ok', latestSeenAt: w.github.now, endDate: new Date('2027-03-26T18:00:00Z'), accessEndedAt: null,
    })
  })

  it("never moves GitHub's clock back", async () => {
    clock = new Date(START.getTime() + 2 * DAY)
    w.github.now = new Date(START.getTime() - DAY)
    await tick()
    expect(row().latestSeenAt).toEqual(START)
  })

  it('keeps the end date when an answer names none', async () => {
    goTo(new Date(START.getTime() + DAY))
    w.github.tokens[token].endsAt = null
    await tick()
    expect(row()).toMatchObject({ lastCheckResult: 'ok', endDate: END })
  })

  it.each([[{ status: 403 }], [{ status: 429 }], [{ status: 500 }], ['offline' as const]])('no answer (%j): only that it was tried', async (outage) => {
    goTo(new Date(START.getTime() + DAY))
    const before = row()
    w.github.outage = outage
    await tick()
    expect(row()).toEqual({ ...before, lastCheckAt: clock, lastCheckResult: 'unknown', updatedAt: expect.any(Date) })
    expect(state()).toBe('active')
  })

  it('no answer when the key file of the vault is gone, and GitHub is not asked', async () => {
    goTo(new Date(START.getTime() + DAY))
    w.vault.remove()
    expect((await tick()).checked).toEqual([{ pluginId: PLUGIN, result: 'unknown' }])
    expect(calls()).toBe(0)
  })

  /** A check during which `change` happens to the plugin's row. */
  const tickWhile = (change: Row) => {
    const { request, ...deps } = w.github.deps
    return tick({ ...deps, request: (options, callback) => {
      Object.assign(db.tables.corePluginInstall.get(PLUGIN)!, change)
      return request!(options, callback)
    } })
  }

  it('nothing over a key that was pasted while it ran', async () => {
    goTo(new Date(START.getTime() + DAY))
    delete w.github.tokens[token]
    await tickWhile({ accessKeyId: 'newer' })
    expect(row()).toMatchObject({ accessKeyId: 'newer', lastCheckResult: 'ok', accessEndedAt: null })
  })

  it('nothing over a clock that was reset while it ran without an answer', async () => {
    goTo(new Date(START.getTime() + DAY))
    w.github.outage = { status: 500 }
    await tickWhile({ latestSeenAt: null })
    expect(row()).toMatchObject({ latestSeenAt: null, lastCheckResult: 'unknown' })
  })
})

describe('a key that GitHub refuses', () => {
  it.each([
    ['401: the token was deleted', () => { delete w.github.tokens[token] }],
    ['404: it lost its repository', () => { w.github.tokens[token].repositories = [] }],
  ])('%s: grace at once, locked after 14 days, and nothing is removed', async (_what, refuse) => {
    refuse()
    const refusedAt = new Date(START.getTime() + DAY)
    goTo(refusedAt)
    await tick()
    expect(row()).toMatchObject({ lastCheckResult: 'ended', accessEndedAt: refusedAt, lockedAt: null })
    expect(state()).toBe('grace')

    goTo(new Date(refusedAt.getTime() + 13 * DAY))
    await tick()
    expect([row().accessEndedAt, state()]).toEqual([refusedAt, 'grace'])

    const lockedAt = new Date(refusedAt.getTime() + 14 * DAY)
    goTo(lockedAt)
    await tick()
    expect([row().lockedAt, state()]).toEqual([lockedAt, 'locked'])
    goTo(new Date(lockedAt.getTime() + 5 * DAY))
    await tick()
    expect(row()).toMatchObject({ lockedAt, removedAt: null, accessKeyId: expect.any(String) })
    expect(db.rows('pluginAccessKey')).toHaveLength(1)
  })

  it('keeps that itself, for the repository it was refused for, until it opens it again', async () => {
    const refused = () => db.rows('pluginAccessKey')[0].refused
    w.github.tokens[token].repositories = []
    const first = new Date(START.getTime() + DAY)
    goTo(first)
    await tick()
    goTo(new Date(START.getTime() + 3 * DAY))
    await tick()
    expect(refused()).toEqual({ [repositoryOf(PLUGIN)]: first.toISOString() })
    w.github.outage = 'offline'
    goTo(new Date(START.getTime() + 4 * DAY))
    await tick()
    expect(refused()).toEqual({ [repositoryOf(PLUGIN)]: first.toISOString() })
    w.github.outage = null
    w.github.tokens[token].repositories = [repositoryOf(PLUGIN)]
    goTo(new Date(START.getTime() + 5 * DAY))
    await tick()
    expect(refused()).toEqual({})
  })

  it('and accepts again is active at once', async () => {
    w.github.tokens[token].repositories = []
    goTo(new Date(START.getTime() + DAY))
    await tick()
    goTo(new Date(START.getTime() + 20 * DAY))
    await tick()
    expect(state()).toBe('locked')
    w.github.tokens[token].repositories = [repositoryOf(PLUGIN)]
    goTo(new Date(START.getTime() + 21 * DAY))
    await tick()
    const restoredAt = clock
    expect(row()).toMatchObject({ accessEndedAt: null, lockedAt: null, restoredAt })
    expect(state()).toBe('active')
    // The people who manage it are told once: a later check of open access is no news.
    goTo(new Date(START.getTime() + 23 * DAY))
    await tick()
    expect(row()).toMatchObject({ lastCheckAt: clock, restoredAt })
  })

  it('is unlocked by a new key, with no check in between', async () => {
    delete w.github.tokens[token]
    goTo(new Date(START.getTime() + DAY))
    await tick()
    goTo(new Date(START.getTime() + 20 * DAY))
    await tick()
    expect(state()).toBe('locked')
    const { key } = w.issue('new', '2027-12-25 18:00:00 UTC', PLUGIN)
    await storeAccessKey({ pluginId: PLUGIN, accessKey: key, actor: ADMIN }, w.github.deps)
    expect([state(), row().lockedAt]).toEqual(['active', null])
  })

  it("is dated by GitHub's clock, so one that ran ahead here does not lengthen the grace", async () => {
    delete w.github.tokens[token]
    w.github.now = new Date(START.getTime() + DAY)
    clock = new Date(START.getTime() + 60 * DAY)
    await tick()
    expect(row().accessEndedAt).toEqual(w.github.now)
  })

  it('keeps its whole grace when this clock is set back for one check', async () => {
    // GitHub answered nothing for 20 days, then refused.
    const refusedAt = new Date(START.getTime() + 20 * DAY)
    delete w.github.tokens[token]
    goTo(refusedAt)
    await tick()
    clock = new Date(START.getTime() - DAY)
    await tick()
    clock = new Date(refusedAt.getTime() + DAY)
    await tick()
    expect(row().accessEndedAt).toEqual(refusedAt)
    expect(state()).toBe('grace')
  })
})

describe('one key that opens two plugins, withdrawn and reissued', () => {
  const reissue = async (endsAt: string) => {
    const shared = w.issue('shared', '2027-09-25 18:00:00 UTC', PLUGIN, OTHER)
    db.tables.corePluginInstall.clear()
    db.tables.pluginAccessKey.clear()
    const { accessKeyId, endDate } = await storeAccessKey({ pluginId: PLUGIN, accessKey: shared.key, actor: ADMIN }, w.github.deps)
    db.seed('corePluginInstall', [PLUGIN, OTHER].map((id) => ({
      pluginId: id, source: repositoryOf(id), access: 'private', accessKeyId, endDate, lastCheckAt: clock, lastCheckResult: 'ok', latestSeenAt: clock,
    })))
    delete w.github.tokens[shared.token]
    const issued = w.issue('reissued', endsAt, PLUGIN, OTHER)
    const stored = await storeAccessKey({ pluginId: PLUGIN, accessKey: issued.key, actor: ADMIN }, w.github.deps)
    goTo(new Date(START.getTime() + DAY))
    return { old: accessKeyId, stored, issued }
  }

  it('the plugin it was not pasted for finds the new key at its next check, with no grace', async () => {
    const { old, stored } = await reissue('2027-06-25 18:00:00 UTC')
    expect(row(OTHER).accessKeyId).toBe(old)
    expect((await tick()).checked).toContainEqual({ pluginId: OTHER, result: 'ok' })
    expect(row(OTHER)).toMatchObject({
      accessKeyId: stored.accessKeyId, endDate: new Date('2027-06-25T18:00:00Z'), accessEndedAt: null, lockedAt: null, lastCheckResult: 'ok',
    })
    expect(db.rows('pluginAccessKey').map((r) => r.id)).toEqual([stored.accessKeyId])
  })

  it('and ends when no stored key opens it', async () => {
    const { old, issued } = await reissue('2027-06-25 18:00:00 UTC')
    delete w.github.tokens[issued.token]
    await tick()
    expect(row(OTHER)).toMatchObject({ accessKeyId: old, lastCheckResult: 'ended', accessEndedAt: clock })
    // Neither passes for one that opens it, should this plugin's row go.
    for (const key of db.rows('pluginAccessKey')) expect(key.refused).toMatchObject({ [repositoryOf(OTHER)]: clock.toISOString() })
  })
})

describe('without GitHub, the end date on record decides', () => {
  it('through ending, grace and the lock, which the tick marks', async () => {
    w.github.outage = 'offline'
    const seen: [string, boolean][] = []
    for (const days of [-31, -30, 0, 13, 14]) {
      goTo(new Date(END.getTime() + days * DAY))
      await tick()
      seen.push([state(), row().lockedAt !== null])
    }
    expect(seen).toEqual([['active', false], ['ending', false], ['grace', false], ['grace', false], ['locked', true]])
  })

  it('marks the lock even when no check is due', async () => {
    goTo(new Date(END.getTime() + 14 * DAY))
    db.tables.corePluginInstall.get(PLUGIN)!.lastCheckAt = clock
    await tick()
    expect(calls()).toBe(0)
    expect(row().lockedAt).toEqual(clock)
  })
})

describe('a Sandboxed plugin', () => {
  const boxed = () => db.rows('pluginInstall')[0]
  const install = (extra: Row = {}) => db.seed('pluginInstall', [{
    pluginId: OTHER, status: 'ready', source: repositoryOf(OTHER), access: 'private', accessKeyId: null, endDate: null, accessEndedAt: null, lockedAt: null, ...extra,
  }])

  it('is checked, ends and locks by the same rule, beside a Core one', async () => {
    install()
    const issued = w.issue('b', '2027-03-25 18:00:00 UTC', OTHER)
    await storeAccessKey({ pluginId: OTHER, accessKey: issued.key, actor: ADMIN }, w.github.deps)
    expect(boxed()).toMatchObject({ lastCheckResult: 'ok', endDate: END })

    goTo(new Date(START.getTime() + CHECK_EVERY_MS))
    expect((await tick()).checked.map((c) => c.pluginId).sort()).toEqual([PLUGIN, OTHER].sort())
    delete w.github.tokens[issued.token]
    goTo(new Date(clock.getTime() + CHECK_EVERY_MS))
    await tick()
    expect(boxed()).toMatchObject({ lastCheckResult: 'ended', accessEndedAt: clock, lockedAt: null })
    goTo(new Date(clock.getTime() + 14 * DAY))
    await tick()
    expect(boxed()).toMatchObject({ lockedAt: clock })
    expect(row()).toMatchObject({ lastCheckResult: 'ok', lockedAt: null })
  })

  it('is not checked while it is public, or uninstalled with its data kept', async () => {
    install({ access: 'public' })
    db.seed('pluginInstall', [{ pluginId: 'gone', status: 'available', source: repositoryOf('gone'), access: 'private', accessKeyId: null, endDate: null }])
    goTo(new Date(START.getTime() + CHECK_EVERY_MS))
    expect((await tick()).checked).toEqual([{ pluginId: PLUGIN, result: 'ok' }])
  })

  it('keeps a key it shares with a Core plugin that moved to another one', async () => {
    const shared = w.issue('shared', '2027-03-25 18:00:00 UTC', PLUGIN, OTHER)
    install()
    const { accessKeyId, pluginIds } = await storeAccessKey({ pluginId: PLUGIN, accessKey: shared.key, actor: ADMIN }, w.github.deps)
    expect(pluginIds.sort()).toEqual([PLUGIN, OTHER].sort())
    await storeAccessKey({ pluginId: PLUGIN, accessKey: w.issue('own', '2027-09-25 18:00:00 UTC', PLUGIN).key, actor: ADMIN }, w.github.deps)
    expect(row().accessKeyId).not.toBe(accessKeyId)
    expect(boxed()).toMatchObject({ accessKeyId })
    expect(db.rows('pluginAccessKey').map((k) => k.id)).toContain(accessKeyId)
  })
})

describe('the renewal text', () => {
  it('is kept for when the catalog can no longer be read', async () => {
    await recordAccessHelp(repositoryOf(PLUGIN), 'Write to mailto:keys@example.com')
    expect(row().accessHelp).toBe('Write to mailto:keys@example.com')
    await recordAccessHelp(repositoryOf(PLUGIN), null)
    expect(row().accessHelp).toBeNull()
  })
})

describe('the token', () => {
  it('is in no line that was printed and in no column, whatever GitHub answered', async () => {
    const outages = [null, { status: 401 }, { status: 404 }, { status: 500 }, 'offline'] as const
    for (const [i, outage] of outages.entries()) {
      goTo(new Date(START.getTime() + (i + 1) * DAY))
      w.github.outage = outage
      await tick()
    }
    const printed = [console.info, console.warn, console.error].flatMap((f) => vi.mocked(f).mock.calls)
    expect(printed.length).toBeGreaterThan(0)
    expect(JSON.stringify([printed, db.rows('corePluginInstall'), db.rows('auditLog')])).not.toContain(token)
    expect(w.github.requests.filter((r) => r.host !== 'api.github.com')).toEqual([])
  })
})
