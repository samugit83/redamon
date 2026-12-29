/**
 * POST /api/plugins/access-keys: pasting the access key of a private Sandboxed plugin. Who may, what
 * is refused before anything is stored, that a Core plugin's key is Root's to add, and that nothing of
 * a key is ever answered or logged.
 *
 * The keys are signed and GitHub is played by the test; everything between the request and the
 * database is the real code.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import type { FetchDeps } from '@/lib/plugins/fetchRemote'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  session: null as { userId: string; role: string } | null,
  /** The account acted as, or null. */
  acting: null as { target: Record<string, unknown> } | null,
  audit: [] as Record<string, unknown>[],
  net: {} as Record<string, unknown>,
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/session', async (orig) => ({ ...(await orig<object>()), getSession: async () => h.session, actAsInForce: async () => h.acting }))
vi.mock('@/lib/audit', async (orig) => ({ ...(await orig<object>()), writeAudit: vi.fn(async (e: Record<string, unknown>) => void h.audit.push(e)) }))
vi.mock('@/lib/plugins/fetchRemote', async (orig) => {
  const real = await orig<typeof import('@/lib/plugins/fetchRemote')>()
  return { ...real, fetchRemote: (url: string, opts: Parameters<typeof real.fetchRemote>[1], deps: FetchDeps = {}) => real.fetchRemote(url, opts, { ...h.net, ...deps }) }
})

import { OTHER, accessKey, repositoryOf } from '@/lib/plugins/__testing__/accessWorld'
import { ECHO, ECHO_REPOSITORY, END, startDistWorld, type DistWorld } from '@/lib/plugins/__testing__/distWorld'
import { makeKeyPair } from '@/lib/plugins/__testing__/ed25519'
import { createFakePrisma, type FakePrisma } from '@/lib/plugins/__testing__/fakePrisma'
import { setNowForTests } from '@/lib/plugins/clock'
import { POST } from './route'

const NOW = new Date('2026-12-01T10:00:00Z')
const APP = 'http://localhost:3000'
let db: FakePrisma
let w: DistWorld
let printed: string[]

beforeEach(async () => {
  db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  h.audit = []
  h.acting = null
  h.session = { userId: 'user-admin', role: 'admin' }
  setNowForTests(() => NOW)
  printed = []
  for (const m of ['info', 'warn', 'error', 'log'] as const) {
    vi.spyOn(console, m).mockImplementation((...args: unknown[]) => void printed.push(args.map(String).join(' ')))
  }
  db.seed('user', [
    { id: 'user-admin', email: 'admin@example.com', role: 'admin' },
    { id: 'user-alice', email: 'alice@example.com', role: 'standard' },
  ])
  w = await startDistWorld(NOW)
  h.net = w.github.deps as Record<string, unknown>
})
afterEach(async () => {
  setNowForTests(null)
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  await w.close()
})

function request(body: unknown, { origin, contentType = 'application/json' }: { origin?: string; contentType?: string } = {}) {
  const headers = new Headers({ host: 'localhost:3000', 'content-type': contentType, ...(origin ? { origin } : {}) })
  return new NextRequest(`${APP}/api/plugins/access-keys`, { method: 'POST', headers, body: JSON.stringify(body) })
}
async function post(body: unknown, opts?: Parameters<typeof request>[1]) {
  const res = await POST(request(body, opts))
  const text = await res.text()
  return { status: res.status, text, body: JSON.parse(text) as Record<string, unknown> }
}
const stored = () => db.rows('pluginAccessKey')
const nothingStored = () => {
  expect(stored()).toEqual([])
  expect(db.rows('auditLog')).toEqual([])
}

describe('a key that is stored', () => {
  it('answers what it opens and until when, and nothing of the key', async () => {
    w.publish({ versions: [{}, { manifest: { version: '1.1.0' } }, { manifest: { version: '1.2.0' }, release: { platform: '>=9.0.0' } }] })
    const { key, token } = w.issue('a', END, ECHO)
    const answer = await post({ accessKey: key })
    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({
      endDate: '2027-06-30T18:00:00.000Z',
      plugins: [{ id: ECHO, displayName: 'Echo', source: ECHO_REPOSITORY, version: '1.1.0', versions: ['1.0.0', '1.1.0', '1.2.0'], installed: false }],
    })
    expect(stored()).toMatchObject([{ pastedForPluginId: ECHO, sources: [ECHO_REPOSITORY], createdByUserId: 'user-admin' }])
    expect(db.rows('auditLog')).toMatchObject([{ action: 'plugin.access_key_stored', targetId: ECHO, actorId: 'user-admin', source: 'admin' }])

    const [encoded] = key.slice('rdmk1.'.length).split('.')
    for (const seen of [answer.text, printed.join('\n'), JSON.stringify([h.audit, db.rows('auditLog'), stored()])]) {
      expect(seen).not.toContain(token)
      expect(seen).not.toContain(token.slice(-20))
      expect(seen).not.toContain(encoded)
    }
  })

  it('unlocks the plugin that is installed, at once', async () => {
    w.publish()
    db.seed('pluginInstall', [{ pluginId: ECHO, status: 'ready', source: ECHO_REPOSITORY, access: 'private', accessKeyId: null, endDate: null, accessEndedAt: null, lockedAt: NOW }])
    const { body } = await post({ pluginId: ECHO, accessKey: w.issue('a', END, ECHO).key })
    expect(body.plugins).toMatchObject([{ installed: true }])
    expect(db.rows('pluginInstall')).toMatchObject([{ accessKeyId: stored()[0].id, endDate: new Date('2027-06-30T18:00:00Z'), lockedAt: null }])
  })
})

describe('who may', () => {
  const body = () => ({ accessKey: w.issue('a', END, ECHO).key })
  beforeEach(() => { w.publish() })
  afterEach(nothingStored)

  it('nobody without a session', async () => {
    h.session = null
    expect((await post(body())).status).toBe(401)
  })

  it('no standard user, and no admin who was demoted since signing in', async () => {
    h.session = { userId: 'user-alice', role: 'admin' }
    expect(await post(body())).toMatchObject({ status: 403, body: { code: 'admin_required' } })
  })

  it('no page of another site, and no form', async () => {
    expect((await post(body(), { origin: 'https://evil.example' })).status).toBe(403)
    expect((await post(body(), { contentType: 'text/plain' })).status).toBe(415)
  })

  it.each(['true', ''])('no admin while acting as someone, with RBAC_PERMISSIONS_ENABLED=%j', async (flag) => {
    vi.stubEnv('RBAC_PERMISSIONS_ENABLED', flag)
    h.acting = { target: { id: 'user-alice', name: 'Alice', email: 'alice@example.com' } }
    expect(await post(body())).toMatchObject({ status: 403, body: { code: 'not_while_acting_as', action: 'store_plugin_key' } })
    expect(h.audit).toMatchObject([{ action: 'act_as.refused' }])
    expect(w.github.requests).toEqual([])
  })
})

describe('a Core plugin is added by Root, never here', () => {
  afterEach(nothingStored)

  it('told by who signed its catalog', async () => {
    w.publish({ key: w.coreSigner, runtime: 'core' })
    expect(await post({ accessKey: w.issue('a', END, ECHO).key })).toMatchObject({ status: 409, body: { code: 'core_key_root_only' } })
  })

  it.each([['installed', null], ['removed, its data kept', NOW]])('told by the record of one that is %s, when its catalog cannot tell', async (_what, removedAt) => {
    db.seed('corePluginInstall', [{ pluginId: ECHO, source: ECHO_REPOSITORY, access: 'private', removedAt }])
    w.github.repositories[ECHO_REPOSITORY] = { private: true, files: {}, releases: [] }
    expect(await post({ accessKey: w.issue('a', END, ECHO).key })).toMatchObject({ status: 409, body: { code: 'core_key_root_only' } })
  })

  it('even together with a Sandboxed one', async () => {
    w.publish()
    db.seed('corePluginInstall', [{ pluginId: OTHER, source: repositoryOf(OTHER), access: 'private', removedAt: null }])
    expect(await post({ accessKey: w.issue('a', END, ECHO, OTHER).key })).toMatchObject({ status: 409, body: { code: 'core_key_root_only' } })
  })
})

describe('a key that is not stored', () => {
  afterEach(nothingStored)
  const refused = async (accessKey: unknown, more: object = {}) => {
    const answer = await post({ accessKey, ...more })
    if (typeof accessKey === 'string') {
      expect(answer.text).not.toContain(accessKey)
      expect(printed.join('\n')).not.toContain(accessKey.slice(-30))
    }
    return { status: answer.status, code: answer.body.code, details: answer.body.details }
  }

  it('it is malformed', async () => {
    const { key, token } = w.issue('a', END, ECHO)
    for (const bad of [token, `${key}x!`, key.replace('rdmk1', 'rdmk9'), 'hello world, this is not a key at all']) {
      expect(await refused(bad)).toMatchObject({ status: 422, code: expect.stringMatching(/^access_key_/) })
    }
    expect(w.github.requests).toEqual([])
  })

  it.each([[{}], [{ accessKey: 7 }], [{ accessKey: 'x'.repeat(10_001) }], [{ accessKey: 'x', pluginId: '../etc' }], [{ accessKey: 'x', source: 'more' }]])('the request is not one: %#', async (body) => {
    expect(await post(body)).toMatchObject({ status: 400, body: { code: 'invalid_request' } })
  })

  it('one of the repositories it names refuses it', async () => {
    w.publish()
    const { token } = w.issue('a', END, ECHO)
    expect(await refused(accessKey(token, ECHO, OTHER))).toMatchObject({ status: 422, code: 'access_key_not_accepted' })
  })

  it('it opens another plugin than the one it is pasted for', async () => {
    w.publish()
    expect(await refused(w.issue('a', END, ECHO).key, { pluginId: OTHER })).toMatchObject({ status: 422, code: 'access_key_other_plugin' })
  })

  it('it never ends', async () => {
    w.publish()
    expect(await refused(w.issue('a', null, ECHO).key)).toMatchObject({ status: 422, code: 'access_key_no_end_date' })
  })

  it('GitHub gave no answer', async () => {
    w.publish()
    const { key } = w.issue('a', END, ECHO)
    w.github.outage = { status: 500 }
    expect(await refused(key)).toMatchObject({ status: 502, code: 'access_key_not_checked' })
  })

  it('the vault cannot encrypt it', async () => {
    w.publish()
    const { key } = w.issue('a', END, ECHO)
    w.vault.remove()
    expect(await refused(key)).toMatchObject({ status: 503, code: 'access_key_vault_unavailable' })
  })

  it('the catalog is of a key nobody trusts, or of another repository', async () => {
    const { key } = w.issue('a', END, ECHO)
    w.publish({ key: makeKeyPair('stranger') })
    expect(await refused(key)).toEqual({ status: 422, code: 'catalog_invalid', details: ['unknown_key'] })
    w.publish({ source: repositoryOf(OTHER) })
    expect(await refused(key)).toEqual({ status: 422, code: 'catalog_invalid', details: ['catalog_misplaced'] })
  })

  it('the repository has no catalog yet', async () => {
    w.github.repositories[ECHO_REPOSITORY] = { private: true, files: {}, releases: [] }
    expect(await refused(w.issue('a', END, ECHO).key)).toMatchObject({ status: 502, code: 'catalog_unavailable' })
  })

  it('the repository is open to everyone, though its catalog calls the plugin private', async () => {
    w.publish({ closed: false })
    expect(await refused(w.issue('a', END, ECHO).key)).toMatchObject({ status: 422, code: 'access_mismatch' })
  })
})
