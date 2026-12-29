/**
 * What a private plugin's lock ends, and what it leaves alone. No new action begins and nothing offers
 * one; a call for an action that was running when it locked still finishes; the data, the approved
 * versions and the worker stay; a new key restores all of it at once.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({ db: null as unknown as Record<string, unknown> }))
vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then((m) => m.overSessionEffectiveUser()))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/session', async (orig) => ({
  ...(await orig<object>()),
  getEffectiveUser: async () => ({ userId: 'user-alice' }),
  getSession: async () => ({ userId: 'user-alice', role: 'standard' }),
}))
vi.mock('@/lib/audit', async (orig) => ({ ...(await orig<object>()), writeAudit: vi.fn() }))

import { actionParams, actionRequest, startEchoRunner } from './__testing__/actionsHarness'
import { ALICE, ALICE_PROJECT, ALICE_SESSION, CALL_SECRET, answer, echoInstall, echoManifest, gatewayRequest, seedWorld, token } from './__testing__/gatewayHarness'
import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld } from './__testing__/distWorld'
import { createFakePrisma, type FakePrisma, type Row } from './__testing__/fakePrisma'
import type { FakeRunner } from './__testing__/fakeRunner'
import { accessTick } from './access/accessCheck'
import { storeAccessKey } from './access/pasteKey'
import { setNowForTests } from './clock'
import { rowContributions } from './contributions'
import { overridesQualify, pluginAccess } from './registry'
import { POST as dataGet } from '@/app/api/plugin-gateway/v1/data/get/route'
import { GET as runList } from '@/app/api/plugin-runner/v1/run-list/route'
import { POST as runAction } from '@/app/api/plugins/[pluginId]/actions/[actionId]/route'
import { GET as sessionSkills } from '@/app/api/plugins/[pluginId]/session-skills/route'

const DAY = 86_400_000
const ENDED = new Date('2026-11-01T00:00:00Z')
/** The end of the 14 days of grace. */
const LOCKS = new Date(ENDED.getTime() + 14 * DAY)
const at = (ms: number) => new Date(LOCKS.getTime() + ms)

let db: FakePrisma
let runner: FakeRunner
let clock: Date
let dist: DistWorld | null

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  clock = at(0)
  dist = null
  setNowForTests(() => clock)
  vi.stubEnv('PLUGIN_CALL_TOKEN_SECRET', CALL_SECRET)
  vi.stubEnv('AUTH_SECRET', 'a'.repeat(64))
  for (const m of ['info', 'warn', 'error', 'log'] as const) vi.spyOn(console, m).mockImplementation(() => {})
  runner = await startEchoRunner({ 'echo/echo': () => ({ result: { ok: 1 } }) })
})
afterEach(async () => {
  await runner.close()
  await dist?.close()
  setNowForTests(null)
  delete process.env.PLUGIN_RUNNER_URL
  delete process.env.PLUGIN_RUNNER_KEY
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

const CONTRIBUTES = { 'chat.session.actions': [{ label: 'Run echo', icon: 'play', action: 'echo' }] }
function world(over: Row = {}) {
  seedWorld(db, {
    install: echoInstall({
      manifest: echoManifest({ contributes: CONTRIBUTES }),
      source: ECHO_REPOSITORY, access: 'private', accessKeyId: 'key-1', endDate: ENDED,
      accessEndedAt: null, lastCheckResult: 'ended', latestSeenAt: null, lockedAt: null, accessHelp: null, ...over,
    }),
  })
  db.seed('pluginData', [{ pluginId: ECHO, ownerType: 'user', ownerId: ALICE, userId: ALICE, collection: 'notes', key: 'k1', value: { a: 1 }, sizeBytes: 7 }])
}
const row = () => db.rows('pluginInstall').find((r) => r.pluginId === ECHO) as never
const start = async () => answer(await runAction(
  actionRequest(ECHO, 'echo', { context: { projectId: ALICE_PROJECT, sessionId: ALICE_SESSION }, params: {} }), actionParams(ECHO, 'echo')))
const call = async (callToken: string) => answer(await dataGet(gatewayRequest('data/get', { collection: 'notes', key: 'k1', owner: 'user' }, { token: callToken })))
const skills = async () => answer(await sessionSkills(
  new NextRequest(`http://localhost:3000/api/plugins/${ECHO}/session-skills?sessionId=${ALICE_SESSION}&projectId=${ALICE_PROJECT}`),
  { params: Promise.resolve({ pluginId: ECHO }) }))

describe('the moment it locks', () => {
  it('until then everything works, all through the 14 days of grace', async () => {
    world()
    clock = at(-1)
    expect(await pluginAccess(ECHO)).toMatchObject({ state: 'grace', locksAt: LOCKS })
    expect((await start()).status).toBe(200)
    expect((await skills()).body.code).not.toBe('plugin_access_locked')
    expect(rowContributions(row())).not.toBeNull()
  })

  it('from then on no action starts and none is offered, though no daily check ran', async () => {
    world()
    expect(await pluginAccess(ECHO)).toMatchObject({ state: 'locked' })
    expect(await start()).toEqual({
      status: 403, body: { error: 'Access to this plugin has ended. Your administrator can restore it.', code: 'plugin_access_locked' },
    })
    expect(runner.actionCalls).toEqual([])
    expect(await skills()).toMatchObject({ status: 403, body: { code: 'plugin_access_locked' } })
    expect(rowContributions(row())).toBeNull()
  })

  it.each<[string, Row]>([
    ['without a key', { accessKeyId: null, endDate: null }],
    ['with an access value this version does not know', { access: 'rented' }],
  ])('a plugin %s is locked from the start', async (_what, over) => {
    world({ endDate: at(100 * DAY), ...over })
    expect((await start()).status).toBe(403)
    expect((await call(await token()))).toMatchObject({ status: 403, body: { code: 'plugin_unavailable' } })
  })
})

describe('a call to the Gateway', () => {
  it('of an action that began before the lock finishes', async () => {
    world()
    clock = at(-20_000)
    const before = await token({ timeoutSeconds: 300 })
    clock = at(20_000)
    expect(await call(before)).toMatchObject({ status: 200 })
  })

  it('with a token issued once it was locked is refused as of a plugin that serves nothing', async () => {
    world()
    clock = at(0)
    const after = await token({ timeoutSeconds: 300 })
    expect(await call(after)).toMatchObject({ status: 403, body: { code: 'plugin_unavailable' } })
    clock = at(20_000)
    expect(await call(after)).toMatchObject({ status: 403, body: { code: 'plugin_unavailable' } })
  })

  it('counts from when GitHub first refused the key, not from its end date', async () => {
    const refused = new Date(ENDED.getTime() - 60 * DAY)
    world({ accessEndedAt: refused })
    const locked = new Date(refused.getTime() + 14 * DAY)
    clock = new Date(locked.getTime() - 10_000)
    const before = await token({ timeoutSeconds: 300 })
    clock = new Date(locked.getTime() + 10_000)
    expect(await call(before)).toMatchObject({ status: 200 })
    expect(await call(await token())).toMatchObject({ status: 403 })
  })

  it("a clock set back doesn't bring access back", async () => {
    world({ latestSeenAt: at(10 * DAY), lockedAt: at(0) })
    clock = new Date(ENDED.getTime() - 100 * DAY)
    expect((await start()).status).toBe(403)
    expect(await call(await token())).toMatchObject({ status: 403 })
  })
})

describe('what a lock leaves alone', () => {
  it('its data, the versions a person approved, its worker', async () => {
    world({ grantedPermissions: ['session:read', 'llm:invoke', 'override:skill.text'] })
    clock = at(DAY)
    await start()
    expect(db.rows('pluginData').map((r) => r.key)).toEqual(['k1'])
    expect(overridesQualify(row())).toBe(true)
    const res = await runList(new NextRequest('http://webapp:3000/api/plugin-runner/v1/run-list', { headers: { 'x-plugin-runner-key': process.env.PLUGIN_RUNNER_KEY! } }))
    expect((await res.json()).plugins).toMatchObject([{ id: ECHO }])
    expect(row()).toMatchObject({ status: 'ready', enabled: true, activeVersion: '1.0.0' })
  })

  it('a public plugin, whatever its row says of a key', async () => {
    world({ access: 'public' })
    clock = at(1000 * DAY)
    expect((await start()).status).toBe(200)
    expect(await call(await token())).toMatchObject({ status: 200 })
  })
})

it('the daily check records the lock, and a new key ends it at once', async () => {
  dist = await startDistWorld(clock)
  dist.publish()
  world()
  db.seed('pluginAccessKey', [{ id: 'key-1', pastedForPluginId: ECHO, sources: [ECHO_REPOSITORY], endDate: ENDED, createdAt: ENDED }])
  await accessTick({ startedAt: at(-DAY), ...dist.github.deps })
  expect(row()).toMatchObject({ lockedAt: clock })
  expect((await start()).status).toBe(403)

  const { key } = dist.issue('new', END, ECHO)
  await storeAccessKey({ accessKey: key, actor: { actorId: null, onBehalfOfUserId: null, actorEmail: null } as never }, dist.github.deps)
  expect(row()).toMatchObject({ lockedAt: null, accessEndedAt: null, lastCheckResult: 'ok' })
  expect((await start()).status).toBe(200)
  expect(rowContributions(row())).not.toBeNull()
})
