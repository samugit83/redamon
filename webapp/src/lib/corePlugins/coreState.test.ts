/**
 * What every page asks about the installed plugins, what the Plugins page shows of a Core one, and what
 * each person can put off. The rule under test all along: what only Root may know is not in the answer
 * to anyone else, whatever a page would do with it.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  standing: {} as Record<string, 'confirmed' | 'unconfirmed'>,
  managers: [] as string[],
  identity: true,
  plugins: [] as unknown[],
  built: [] as unknown[],
  end: vi.fn(),
  kept: [] as unknown[],
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/authz/rootPowers', () => ({ rootStanding: async (id: string) => h.standing[id] ?? 'none' }))
vi.mock('@/lib/authz/adminPermission', () => ({ accountHolds: async (id: string) => h.managers.includes(id) }))
vi.mock('@/lib/authz/flags', () => ({ rbacFlags: () => ({ identity: h.identity }) }))
vi.mock('./index.generated', () => ({ get CORE_PLUGINS() { return h.plugins }, CORE_PLUGIN_ENTRIES: [] }))
vi.mock('./server.generated', () => ({ get CORE_RECORD() { return h.built.length ? { plugins: h.built } : null } }))
vi.mock('./operation', () => ({
  lastEnd: h.end, operationView: async (r: { operation: string }) => ({ operation: r.operation, version: '2.0.0', state: 'waiting', step: null, placed: false }),
}))

vi.mock('./operationFiles', () => ({ keptOperations: async () => h.kept }))

import { createFakePrisma, type FakePrisma, type Row } from '@/lib/plugins/__testing__/fakePrisma'
import { setNowForTests } from '@/lib/plugins/clock'
import { buildCorePage } from './cardModel'
import { readCoreState } from './coreState'
import { recordMark } from './noticeMarks'

const DAY = 86_400_000
const END = new Date('2027-03-25T18:00:00Z')
const at = (days: number) => new Date(END.getTime() + days * DAY)
const ID = 'example'
const HELP = 'Write to keys@example.com.'
let db: FakePrisma

const built = (change: object = {}) => ({
  id: ID, version: '1.0.0', source: 'redamon-dist/redamon-dist-example', coreHooks: '>=1.0.0 <2.0.0', redamon: '>=8.0.0 <9.0.0', alwaysAvailable: ['stop_job'], ...change,
})
const core = (row: Row = {}) => db.seed('corePluginInstall', [{
  pluginId: ID, version: '1.0.0', access: 'private', source: 'redamon-dist/redamon-dist-example', accessKeyId: 'k1', endDate: END, accessHelp: HELP, ...row,
}])
const sandboxed = (row: Row = {}) => db.seed('pluginInstall', [{
  pluginId: 'echo', status: 'ready', enabled: true, activeVersion: '1.0.0', access: 'private', accessKeyId: 'k2', endDate: END,
  manifest: { displayName: 'Echo' }, source: 'redamon-dist/redamon-dist-echo', ...row,
}])
const clock = (days: number) => setNowForTests(() => at(days))

beforeEach(() => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  Object.assign(h, {
    standing: { root: 'confirmed', chosen: 'unconfirmed' }, managers: ['root', 'admin'], identity: true, built: [built()], kept: [],
    plugins: [{ id: ID, displayName: 'Example', version: '1.0.0', docs: { home: 'Home', gettingStarted: 'Getting-Started' } }],
  })
  h.end.mockReset().mockResolvedValue(null)
  clock(-100)
})
afterEach(() => setNowForTests(null))

describe('the state every page asks for', () => {
  it('is empty, and reads no marks, when nothing is installed', async () => {
    Object.assign(h, { plugins: [], built: [] })
    const marks = vi.spyOn((h.db as { corePluginUserNotice: { findMany: () => unknown } }).corePluginUserNotice, 'findMany')
    expect(await readCoreState('root')).toEqual({ plugins: [], notices: [] })
    expect(marks).not.toHaveBeenCalled()
  })

  it('tells everyone the same of an installed plugin, and nothing else', async () => {
    core()
    const plugin = {
      id: ID, displayName: 'Example', version: '1.0.0', docs: { gettingStarted: 'Getting-Started' }, locked: false, firstUseHint: true,
      alwaysAvailable: ['delete', 'export', 'paste_key', 'read', 'remove', 'remove_and_delete_data', 'stop_job'],
    }
    for (const who of ['member', 'admin', 'root']) expect(await readCoreState(who)).toEqual({ plugins: [plugin], notices: [] })
  })

  it('says that it is locked, and keeps the dates and the help from everyone but the confirmed Root', async () => {
    core()
    clock(-20)
    expect((await readCoreState('root')).notices).toEqual([expect.objectContaining({ state: 'ending', manages: true, accessHelp: HELP })])
    for (const who of ['member', 'admin', 'chosen']) expect((await readCoreState(who)).notices).toEqual([])
    clock(20)
    for (const who of ['member', 'admin', 'chosen']) {
      const state = await readCoreState(who)
      expect(state.plugins[0].locked).toBe(true)
      expect(state.notices).toEqual([expect.objectContaining({ state: 'locked', manages: false, dialogDue: false, everywhere: false })])
      expect(state.notices[0]).toMatchObject({ endsAt: null, locksAt: null, keyStopped: false })
      expect(JSON.stringify(state)).not.toContain(HELP)
    }
  })

  it('a plugin built on this machine, or whose row is gone, never reads as open by mistake', async () => {
    core({ source: null })
    h.built = [built({ source: null })]
    clock(400)
    expect(await readCoreState('root')).toMatchObject({ plugins: [{ locked: false }], notices: [] })
    h.built = [built()]
    db = createFakePrisma()
    h.db = db as unknown as Record<string, unknown>
    expect((await readCoreState('root')).plugins[0].locked).toBe(true)
  })

  it('a removed plugin is told of no more, though its row stays', async () => {
    core({ removedAt: at(-10) })
    Object.assign(h, { plugins: [], built: [] })
    clock(20)
    expect(await readCoreState('root')).toEqual({ plugins: [], notices: [] })
  })

  it('a private Sandboxed plugin is told to whoever manages plugins, and to no one else', async () => {
    Object.assign(h, { plugins: [], built: [] })
    sandboxed()
    clock(1)
    expect((await readCoreState('admin')).notices).toEqual([expect.objectContaining({ pluginId: 'echo', displayName: 'Echo', runtime: 'sandboxed', state: 'grace', manages: true })])
    expect((await readCoreState('member')).notices).toEqual([])
  })

  it('a hint is not offered again once it was answered, by that person alone', async () => {
    core()
    expect(await recordMark('member', ID, 'first_use_hint')).toBe(true)
    expect((await readCoreState('member')).plugins[0].firstUseHint).toBe(false)
    expect((await readCoreState('admin')).plugins[0].firstUseHint).toBe(true)
  })
})

describe('the marks', () => {
  it('of a manager are refused to anyone who does not manage that plugin', async () => {
    core()
    sandboxed()
    for (const who of ['member', 'admin', 'chosen']) {
      for (const mark of ['snooze_ending', 'dismiss_grace_today', 'close_locked_dialog', 'restored_seen', 'getting_started'] as const) {
        expect(await recordMark(who, ID, mark)).toBe(false)
      }
    }
    expect(await recordMark('member', 'echo', 'snooze_ending')).toBe(false)
    expect(await recordMark('admin', 'echo', 'snooze_ending')).toBe(true)
    expect(await recordMark('admin', 'gone', 'snooze_ending')).toBe(false)
    expect(db.rows('corePluginUserNotice').map((r) => [r.userId, r.pluginId])).toEqual([['admin', 'echo']])
  })

  it('put a notice off for 7 days, and the end of access for one', async () => {
    core()
    clock(-20)
    await recordMark('root', ID, 'snooze_ending')
    expect((await readCoreState('root')).notices).toEqual([])
    clock(-13)
    expect((await readCoreState('root')).notices).toHaveLength(1)
    clock(2)
    await recordMark('root', ID, 'dismiss_grace_today')
    expect((await readCoreState('root')).notices).toEqual([])
    clock(3)
    expect((await readCoreState('root')).notices).toHaveLength(1)
    clock(20)
    expect((await readCoreState('root')).notices[0].dialogDue).toBe(true)
    await recordMark('root', ID, 'close_locked_dialog')
    expect((await readCoreState('root')).notices[0]).toMatchObject({ state: 'locked', dialogDue: false })
  })

  it('Getting Started is of the plugin, set once, and only for a Core one', async () => {
    core()
    sandboxed()
    await recordMark('root', ID, 'getting_started')
    clock(-50)
    await recordMark('root', ID, 'getting_started')
    expect(db.rows('corePluginInstall')[0].gettingStartedShownAt).toEqual(at(-100))
    expect(await recordMark('root', 'echo', 'getting_started')).toBe(false)
    expect(await recordMark('member', 'echo', 'first_use_hint')).toBe(false)
  })
})

describe('the cards of the Plugins page', () => {
  it('for a member, an admin and a Root not confirmed yet hold nothing that only Root may know', async () => {
    core({ signer: 'dev:0123456789abcdef' })
    for (const who of ['member', 'admin', 'chosen']) {
      expect(await buildCorePage(who)).toEqual({
        cards: [{ id: ID, displayName: 'Example', version: '1.0.0', access: 'private', docs: true }], managedBy: 'root',
      })
    }
  })

  it('for Root hold the access, the origin, the ranges and where to start', async () => {
    core({ signer: 'dev:0123456789abcdef' })
    clock(-20)
    const page = await buildCorePage('root')
    expect(page).toMatchObject({ managedBy: 'reader', cards: [{ root: {
      status: 'installed', accessState: { state: 'ending', accessHelp: HELP }, repository: 'redamon-dist/redamon-dist-example', devKey: '0123456789abcdef',
      works: { coreHooks: '>=1.0.0 <2.0.0', redamon: '>=8.0.0 <9.0.0' }, operation: null, failed: null, startHere: 'Getting-Started',
    } }] })
    await recordMark('root', ID, 'getting_started')
    expect((await buildCorePage('root'))!.cards[0].root!.startHere).toBeNull()
  })

  it('show Root a plugin on its way in, one that is gone but left its data, and why the last operation failed', async () => {
    Object.assign(h, { plugins: [], built: [] })
    core({ version: null, operation: 'install' })
    expect(await buildCorePage('root')).toMatchObject({ cards: [{ id: ID, version: null, docs: false, root: { status: 'installing', operation: { operation: 'install' }, startHere: null } }] })
    expect(await buildCorePage('member')).toBeNull()

    db = createFakePrisma()
    h.db = db as unknown as Record<string, unknown>
    core({ removedAt: at(-120), signer: 'dev:0123456789abcdef' })
    h.end.mockResolvedValue({ state: 'failed', op: 'remove', reason: 'No space left.' })
    expect(await buildCorePage('root')).toMatchObject({ cards: [{ root: { status: 'removed', devKey: null, failed: { operation: 'remove', reason: 'No space left.' } } }] })
    db = createFakePrisma()
    h.db = db as unknown as Record<string, unknown>
    core({ removedAt: at(-120), dataDeletedAt: at(-119) })
    expect((await buildCorePage('root'))!.cards).toEqual([])
    await db.corePluginInstall.updateMany({ where: { pluginId: ID }, data: { operation: 'install' } })
    expect((await buildCorePage('root'))!.cards).toMatchObject([{ root: { status: 'installing' } }])
  })

  it('tell Root for a day why a first installation failed, which left no card', async () => {
    Object.assign(h, { plugins: [], built: [] })
    const op = (change: object) => ({ id: 'gone', op: 'install', state: 'failed', version: '1.0.0', reason: 'No space left.', startedAt: at(-101), updatedAt: at(-100.5), finishedAt: at(-100.5), ...change })
    h.kept = [op({ startedAt: at(-103), reason: 'Older.' }), op({}), op({ startedAt: at(-102), reason: 'Older too.' })]
    expect((await buildCorePage('root'))!.failedInstalls).toEqual([{ pluginId: 'gone', version: '1.0.0', reason: 'No space left.' }])
    expect(await buildCorePage('admin')).toBeNull()
    for (const last of [{ state: 'done' }, { op: 'remove' }, { state: 'running' }]) {
      h.kept = [op({}), op({ startedAt: at(-100.9), ...last })]
      expect(await buildCorePage('root')).not.toHaveProperty('failedInstalls')
    }
    h.kept = [op({ finishedAt: at(-101.1) })]
    expect(await buildCorePage('root')).not.toHaveProperty('failedInstalls')
    h.kept = [op({ id: ID })]
    core({ version: null, operation: 'install' })
    expect(await buildCorePage('root')).not.toHaveProperty('failedInstalls')
  })

  it('without accounts of Root’s kind, the server’s command line manages them', async () => {
    core()
    Object.assign(h, { identity: false, standing: {} })
    expect(await buildCorePage('admin')).toMatchObject({ managedBy: 'host', cards: [{ id: ID }] })
    expect((await buildCorePage('admin'))!.cards[0].root).toBeUndefined()
  })
})
