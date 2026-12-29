/**
 * Every route under /api/core-plugins, walked from the folder, so a new one without a row here fails.
 *
 * Those that install, update or remove a Core plugin, or take its access key, pass one guard in one
 * order. Real here: the guard, Root's resolution, the step-up password, the act-as refusal and the
 * proof; the session, Prisma (the share routes' in-memory store) and the libraries are doubles.
 *
 * @vitest-environment node
 */
import { readdirSync } from 'node:fs'
import path from 'node:path'
import bcrypt from 'bcryptjs'
import { NextRequest, NextResponse } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createShareDb, shareAccount, type ShareAccount, type ShareDb } from '@/lib/authz/__testing__/shareDb'

const h = vi.hoisted(() => ({
  client: null as unknown as Record<string | symbol, unknown>,
  reads: 0,
  identity: null as null | { session: { userId: string; role: string }; principal: unknown; actingAs: unknown },
  lib: vi.fn(),
  mark: vi.fn(),
}))
// Each spends the proof as the real one does, so a route that hands over none, or a used one, fails.
const library = vi.hoisted(() => (name: string) => async (asked: { proof?: unknown }) => {
  if (asked.proof) (await import('@/lib/corePlugins/rootProof')).spendRootProof(asked.proof as never)
  const { proof, ...rest } = asked
  return h.lib(name, { ...rest, proved: proof !== undefined })
})
vi.mock('@/lib/prisma', () => {
  const client = new Proxy({}, { get: (_t, k) => { h.reads++; return h.client[k] } })
  return { default: client, prisma: client }
})
vi.mock('@/lib/session', () => {
  const getSession = async () => { h.reads++; return h.identity?.session ?? null }
  return {
    getSession,
    getAuthzIdentity: async () => h.identity,
    requireSession: async () => (await getSession()) ?? NextResponse.json({ error: 'Unauthorized' }, { status: 401 }),
    getEffectiveUser: async () => null,
    isInternalRequest: () => false,
    mayActAs: async () => true,
    actAsInForce: async () => (h.identity?.actingAs ? { target: h.identity.actingAs, expiresAt: null } : null),
  }
})
vi.mock('@/lib/corePlugins/addPlugin', () => ({
  addWithKey: library('addWithKey'), addFromRepository: library('addFromRepository'),
  versionsOf: async (id: string) => h.lib('versionsOf', { id }),
}))
vi.mock('@/lib/corePlugins/install', async (original) => ({
  ...(await original<object>()), stageCoreInstall: library('stageCoreInstall'), giveUpCoreOperation: library('giveUpCoreOperation'),
}))
vi.mock('@/lib/corePlugins/removal', async (original) => ({
  ...(await original<object>()),
  removeCorePlugin: library('removeCorePlugin'), removeCorePluginAndData: library('removeCorePluginAndData'),
  removalPlan: async (id: string) => h.lib('removalPlan', { id }),
}))
vi.mock('@/lib/corePlugins/operation', async (original) => ({ ...(await original<object>()), readOperation: async (id: string) => h.lib('readOperation', { id }) }))
vi.mock('@/lib/corePlugins/repositoryFor', () => ({ repositoryFor: async (id: string, asked?: string) => asked ?? `redamon-dist/redamon-dist-${id}` }))
vi.mock('@/lib/corePlugins/updateFollow', () => ({ updateFollow: async () => h.lib('updateFollow', {}) }))
vi.mock('@/lib/corePlugins/coreState', () => ({ readCoreState: async (id: string) => h.lib('readCoreState', { id }) }))
vi.mock('@/lib/corePlugins/noticeMarks', async (original) => ({ ...(await original<object>()), recordMark: h.mark }))

import { clearCapabilityCachesForTests } from '@/lib/authz/capabilities'
import { setFlagsForTests } from '@/lib/authz/flags'
import { clearPrincipalCacheForTests } from '@/lib/authz/principal'
import { clearInstanceRootCacheForTests } from '@/lib/authz/root'
import { CoreInstallRefused } from '@/lib/corePlugins/install'
import { __resetThrottle } from '@/lib/loginThrottle'

const PASSWORD = 'root-pass-0001-long'
const HASH = bcrypt.hashSync(PASSWORD, 4)
const KEY = 'rdk1_not-a-real-key'
const HERE = __dirname
const ID = 'example'

type Handler = (request: NextRequest, context: { params?: Promise<Record<string, string>> }) => Promise<Response>
interface Post { body: object; calls: [string, object]; status: number }

/** One accepted body of each route for Root, and what its library is asked. */
const OPERATIONS: Record<string, Post> = {
  add: { body: { accessKey: KEY }, calls: ['addWithKey', { accessKey: KEY }], status: 200 },
  '[pluginId]/access-key': { body: { accessKey: KEY }, calls: ['addWithKey', { pluginId: ID, accessKey: KEY }], status: 200 },
  '[pluginId]/install': {
    body: { version: '1.0.0' }, calls: ['stageCoreInstall', { version: '1.0.0', repository: `redamon-dist/redamon-dist-${ID}` }], status: 202,
  },
  '[pluginId]/update': {
    body: { version: '1.1.0' }, calls: ['stageCoreInstall', { version: '1.1.0', repository: `redamon-dist/redamon-dist-${ID}` }], status: 202,
  },
  '[pluginId]/remove': { body: { deleteData: false }, calls: ['removeCorePlugin', { pluginId: ID }], status: 202 },
  '[pluginId]/give-up': { body: {}, calls: ['giveUpCoreOperation', { pluginId: ID }], status: 200 },
}
const ROOT_READS = ['update-follow', '[pluginId]/removal-plan', '[pluginId]/operation', '[pluginId]/versions']
const EVERYONE = ['state', '[pluginId]/notice']

const routesHere = () => (readdirSync(HERE, { recursive: true }) as string[])
  .filter((f) => path.basename(f) === 'route.ts').map((f) => path.dirname(f)).sort()

let db: ShareDb
const accounts: Record<string, ShareAccount> = {}
const add = (account: ShareAccount) => { accounts[account.id] = account; db.addUser(account) }
function signIn(id: string, actingAs?: string) {
  h.identity = { session: { userId: id, role: accounts[id].role }, principal: accounts[id], actingAs: actingAs ? accounts[actingAs] : null }
}

async function call(route: string, method: 'GET' | 'POST', init: { body?: unknown; origin?: string; type?: string; id?: string } = {}) {
  const { body, origin = 'http://localhost', type = 'application/json', id = ID } = init
  const handler = ((await import(/* @vite-ignore */ path.join(HERE, route, 'route.ts'))) as Record<string, Handler>)[method]
  const request = new NextRequest(`http://localhost/api/core-plugins/${route.replace('[pluginId]', 'x')}`, {
    method, headers: { origin, ...(method === 'POST' ? { 'content-type': type } : {}) },
    ...(method === 'POST' ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}),
  })
  const response = await handler(request, route.includes('[pluginId]') ? { params: Promise.resolve({ pluginId: id }) } : { params: undefined })
  const text = await response.text()
  return { status: response.status, headers: response.headers, text, json: text ? JSON.parse(text) as Record<string, unknown> : {} }
}
const operate = (route: string, more: object = {}, init: Parameters<typeof call>[2] = {}) =>
  call(route, 'POST', { body: { ...OPERATIONS[route].body, stepUpPassword: PASSWORD, ...more }, ...init })

beforeEach(() => {
  db = createShareDb()
  h.client = db.client as Record<string | symbol, unknown>
  add(shareAccount('alice'))
  add(shareAccount('admin-1', { role: 'admin' }))
  add(shareAccount('root', { role: 'admin', password: HASH }))
  db.setRoot('root', new Date('2026-10-01T00:00:00Z'))
  setFlagsForTests({ identity: true, permissions: true })
  clearCapabilityCachesForTests()
  clearInstanceRootCacheForTests()
  clearPrincipalCacheForTests()
  __resetThrottle()
  h.lib.mockReset().mockResolvedValue({ answered: true })
  h.mark.mockReset().mockResolvedValue(true)
  signIn('root')
  h.reads = 0
  for (const m of ['info', 'warn', 'error'] as const) vi.spyOn(console, m).mockImplementation(() => {})
})
afterEach(() => {
  setFlagsForTests(null)
  h.identity = null
  vi.restoreAllMocks()
})

it('every route is in one of the three lists', () => {
  expect(routesHere()).toEqual([...Object.keys(OPERATIONS), ...ROOT_READS, ...EVERYONE].sort())
})

describe.each(Object.keys(OPERATIONS))('POST %s', (route) => {
  const nothingAsked = () => expect(h.lib).not.toHaveBeenCalled()

  it('asks its library once, with a proof of Root, and is never kept', async () => {
    const { status, headers, json } = await operate(route)
    const [name, asked] = OPERATIONS[route].calls
    expect(h.lib.mock.calls).toEqual([[name, { ...asked, proved: true }]])
    expect(status).toBe(OPERATIONS[route].status)
    expect(headers.get('cache-control')).toBe('no-store')
    expect(json).toBeTruthy()
  })

  it('is a 404 with identity off, and nothing is read', async () => {
    setFlagsForTests({ identity: false })
    expect((await operate(route)).status).toBe(404)
    expect(h.reads).toBe(0)
    nothingAsked()
  })

  it('refuses whoever is signed out, another origin and a form, in that order', async () => {
    expect(await operate(route, {}, { origin: 'http://evil.test' })).toMatchObject({ status: 403 })
    expect(await operate(route, {}, { type: 'text/plain' })).toMatchObject({ status: 415 })
    h.identity = null
    expect(await operate(route, {}, { origin: 'http://evil.test', type: 'text/plain' })).toMatchObject({ status: 401 })
    nothingAsked()
  })

  it('refuses Root while acting as someone, whatever the password, and spends no attempt of it', async () => {
    signIn('root', 'alice')
    for (let i = 0; i < 30; i++) {
      expect(await operate(route, { stepUpPassword: 'wrong' })).toMatchObject({ status: 403, json: { code: 'not_while_acting_as', action: 'manage_core_plugins' } })
    }
    signIn('root')
    expect((await operate(route)).status).toBe(OPERATIONS[route].status)
  })

  it.each([['alice', true], ['admin-1', true], ['root', false]])('refuses %s (Root confirmed: %s) before any password', async (who, confirmed) => {
    if (!confirmed) db.setRoot('root', null)
    clearInstanceRootCacheForTests()
    signIn(who)
    expect(await operate(route)).toMatchObject({ status: 403, json: { code: 'root_only' } })
    nothingAsked()
  })

  it("needs Root's own password", async () => {
    expect(await operate(route, { stepUpPassword: undefined })).toMatchObject({ json: { code: 'step_up_required' } })
    expect(await operate(route, { stepUpPassword: 'wrong-password' })).toMatchObject({ json: { code: 'step_up_failed' } })
    nothingAsked()
  })

  it('refuses a field it does not know, without quoting what was sent', async () => {
    const refused = await operate(route, { surprise: 'a-secret-value' })
    expect(refused).toMatchObject({ status: 400, json: { code: 'invalid_request' } })
    expect(refused.text).not.toMatch(/a-secret-value|rdk1_/)
    nothingAsked()
  })

  it.runIf(route.includes('[pluginId]'))('is a 404 for a name no plugin can have', async () => {
    for (const id of ['../x', 'state', 'Example', '']) expect((await operate(route, {}, { id })).status, id).toBe(404)
    nothingAsked()
  })

  it("answers a refusal of the library in its words, and an error it did not mean with none of them", async () => {
    h.lib.mockRejectedValueOnce(new CoreInstallRefused('work_running', 'Stop what is running first: a scan on Acme.', ['a scan on Acme']))
    expect(await operate(route)).toMatchObject({ status: 409, json: { code: 'work_running', details: ['a scan on Acme'] } })
    h.lib.mockRejectedValueOnce(new Error(`connect failed with ${KEY}`))
    const failed = await operate(route)
    expect(failed.status).toBe(500)
    expect(failed.text).not.toContain(KEY)
  })
})

describe('what each asks of its library', () => {
  it('add takes a key or a repository of a distribution, never both or an address', async () => {
    const repository = 'redamon-dist/redamon-dist-example'
    await call('add', 'POST', { body: { repository, stepUpPassword: PASSWORD } })
    expect(h.lib.mock.calls).toEqual([['addFromRepository', { repository, proved: true }]])
    for (const body of [{ repository, accessKey: KEY }, { repository: 'https://evil.test/x' }, { repository: 'someone/else' }, {}]) {
      expect((await call('add', 'POST', { body: { ...body, stepUpPassword: PASSWORD } })).status).toBe(400)
    }
  })

  it('remove deletes data only when it is asked in so many words, with the typed id', async () => {
    const remove = (body: object) => call('[pluginId]/remove', 'POST', { body: { ...body, stepUpPassword: PASSWORD } })
    for (const body of [{}, { deleteData: true }, { deleteData: 'true', typedId: ID }, { deleteData: false, typedId: ID }]) {
      expect((await remove(body)).status, JSON.stringify(body)).toBe(400)
    }
    expect(h.lib).not.toHaveBeenCalled()
    await remove({ deleteData: true, typedId: ID })
    expect(h.lib.mock.calls).toEqual([['removeCorePluginAndData', { pluginId: ID, typedId: ID, proved: true }]])
  })

  it('give-up says when the updater is at work', async () => {
    h.lib.mockResolvedValue(false)
    expect(await operate('[pluginId]/give-up')).toMatchObject({ status: 409, json: { code: 'at_work' } })
  })
})

describe.each(ROOT_READS)('GET %s', (route) => {
  it('answers the confirmed Root, without a password', async () => {
    expect(await call(route, 'GET')).toMatchObject({ status: 200, json: { answered: true } })
  })

  it('refuses everyone else, and is a 404 with identity off', async () => {
    for (const who of ['alice', 'admin-1']) {
      signIn(who)
      expect(await call(route, 'GET')).toMatchObject({ status: 403, json: { code: 'root_only' } })
    }
    h.identity = null
    expect((await call(route, 'GET')).status).toBe(401)
    signIn('root')
    db.setRoot('root', null)
    clearInstanceRootCacheForTests()
    expect((await call(route, 'GET')).status).toBe(403)
    setFlagsForTests({ identity: false })
    expect((await call(route, 'GET')).status).toBe(404)
    expect(h.lib).not.toHaveBeenCalled()
  })
})

describe('what everyone may ask', () => {
  it("state answers about the signed-in person, also while acting as someone", async () => {
    signIn('root', 'alice')
    expect(await call('state', 'GET')).toMatchObject({ status: 200 })
    expect(h.lib.mock.calls).toEqual([['readCoreState', { id: 'root' }]])
    h.identity = null
    expect((await call('state', 'GET')).status).toBe(401)
  })

  it('notice keeps a mark of the signed-in person', async () => {
    signIn('alice')
    const mark = (body: object, init = {}) => call('[pluginId]/notice', 'POST', { body, ...init })
    expect(await mark({ mark: 'first_use_hint' })).toMatchObject({ status: 204 })
    expect(h.mark.mock.calls).toEqual([['alice', ID, 'first_use_hint']])
    expect((await mark({ mark: 'delete_everything' })).status).toBe(400)
    expect((await mark({ mark: 'first_use_hint', userId: 'root' })).status).toBe(400)
    expect((await mark({ mark: 'first_use_hint' }, { origin: 'http://evil.test' })).status).toBe(403)
    h.mark.mockResolvedValue(false)
    expect((await mark({ mark: 'snooze_ending' })).status).toBe(404)
  })
})
