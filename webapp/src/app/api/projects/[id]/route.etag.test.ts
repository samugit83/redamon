/**
 * GET /api/projects/[id] for a browser (P3-10, R#10): `private, no-cache` with an ETag that is the
 * hash of the exact answer this reader gets, so a revalidation by another identity on the same
 * browser (a logout then another login, an act-as switch) never gets a 304 for the previous
 * reader's view; authorization runs before any 304; `?fields=` narrows the reader's own view and
 * never returns a column that view withholds. An answer holding a `share: secret` column (the
 * owner's) is `no-store` with no ETag, so it never lands in the browser's disk cache. Service
 * callers are untouched: no ETag, no 304, no field selection.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { createHash } from 'crypto'
import { NextRequest, NextResponse } from 'next/server'

const MASTER = 'internal-key-for-tests-0000000000000'
vi.stubEnv('INTERNAL_API_KEY', MASTER)

const FAKE = 'rbac-fake-share-secret-0002'
const h = vi.hoisted(() => ({ level: 'owner' as string | null, reads: 0 }))

vi.mock('@/lib/prisma', () => ({
  default: {
    project: {
      findUnique: async ({ where }: { where: { id: string } }) => {
        h.reads++
        return {
          id: where.id, userId: 'owner-1', name: 'p', targetDomain: 'example.com', ipMode: false,
          domainBatchMode: false, nucleiSelectedCustomTemplates: [], nucleiTemplates: [], nucleiCustomTemplates: [],
          cypherfixGithubToken: FAKE,
          graphqlAuthValue: FAKE,
          roeClientContactEmail: 'client@example.com',
          httpxCustomHeaders: [`X-Api-Key: ${FAKE}`],
          graphqlAuthHeader: 'X-Graphql-Auth',
          updatedAt: new Date('2026-11-30T10:00:00.000Z'),
          user: { id: 'owner-1', name: 'Owner', email: 'owner@example.com' },
          authProfile: null,
          nodeFilter: null, nodeFilterExemptions: [], tradecraftChoices: [],
        }
      },
    },
    nucleiTemplate: { findMany: async () => [] },
    userSettings: { findUnique: async () => null },
  },
}))
vi.mock('@/lib/userSkillAgentPayload', () => ({ userSkillsForAgent: async () => [] }))
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: vi.fn() }))
vi.mock('@/lib/audit', () => ({ writeAudit: vi.fn() }))
vi.mock('@/lib/authz/guards', async () => {
  const real = await vi.importActual<typeof import('@/lib/authz/guards')>('@/lib/authz/guards')
  return {
    ...real,
    // h.level null is a person who reaches nothing of the project: the guard's 404.
    requirePermission: async (_r: Request, permission: string, opts: { projectId?: string } = {}) => {
      if (h.level === null) return NextResponse.json({ error: 'Not found' }, { status: 404 })
      return {
        session: { userId: 'caller-1', role: 'standard' },
        principal: { id: 'caller-1', role: 'standard' },
        actingAs: null,
        effective: { userId: 'caller-1' },
        permission,
        access: { project: { id: opts.projectId, userId: 'owner-1' }, level: h.level },
      }
    },
  }
})

import { GET } from './route'

const params = { params: Promise.resolve({ id: 'proj-1' }) }

/** The tag conditionalJson would give these bytes. */
const tagOf = (text: string) => `"${createHash('sha256').update(text).digest('base64url')}"`

function get(query = '', headers: Record<string, string> = {}) {
  return GET(new NextRequest(`http://localhost/api/projects/proj-1${query}`, { headers }), params)
}

beforeEach(() => {
  h.level = 'owner'
  h.reads = 0
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('an answer that holds the owner\'s secrets is never cached', () => {
  test("the owner's whole row: no-store, no ETag, and never a 304, whatever tag is sent", async () => {
    const first = await get()
    expect(first.status).toBe(200)
    expect(first.headers.get('etag')).toBeNull()
    expect(first.headers.get('cache-control')).toBe('no-store')
    const text = await first.text()
    expect(JSON.parse(text).cypherfixGithubToken).toBe(FAKE)
    for (const tag of [tagOf(text), `W/${tagOf(text)}`, '*']) {
      const again = await get('', { 'if-none-match': tag })
      expect(again.status, tag).toBe(200)
      expect(again.headers.get('etag')).toBeNull()
      expect(again.headers.get('cache-control')).toBe('no-store')
      expect(await again.text()).toBe(text)
    }
  })

  test("the owner's selection: with a secret column no-store, without one an ETag and its 304", async () => {
    const secret = await get('?fields=id,cypherfixGithubToken')
    expect(await secret.json()).toEqual({ id: 'proj-1', cypherfixGithubToken: FAKE })
    expect(secret.headers.get('etag')).toBeNull()
    expect(secret.headers.get('cache-control')).toBe('no-store')

    const plain = await get('?fields=id,name')
    expect(plain.headers.get('cache-control')).toBe('private, no-cache')
    const etag = plain.headers.get('etag')
    expect(etag).toMatch(/^"[A-Za-z0-9_-]{20,}"$/)
    expect((await get('?fields=id,name', { 'if-none-match': etag! })).status).toBe(304)
  })
})

describe('the ETag names the reader', () => {
  test("a collaborator's view, without secrets, carries an ETag and private, no-cache; the same reader revalidates to a 304", async () => {
    h.level = 'read'
    const first = await get()
    expect(first.status).toBe(200)
    const etag = first.headers.get('etag')
    expect(etag).toMatch(/^"[A-Za-z0-9_-]{20,}"$/)
    expect(first.headers.get('cache-control')).toBe('private, no-cache')

    const again = await get('', { 'if-none-match': etag! })
    expect(again.status).toBe(304)
    expect(await again.text()).toBe('')
    expect(again.headers.get('etag')).toBe(etag)
  })

  test("a collaborator revalidating with a tag of the owner's answer gets 200 and its own view, not a 304", async () => {
    const ownerTag = tagOf(await (await get()).text())
    h.level = 'read'
    const res = await get('', { 'if-none-match': ownerTag })
    expect(res.status).toBe(200)
    expect(res.headers.get('etag')).not.toBe(ownerTag)
    const text = await res.text()
    expect(text).not.toContain(FAKE)
    expect(text).not.toContain('client@example.com')
    expect(JSON.parse(text)).toMatchObject({ id: 'proj-1', targetDomain: 'example.com' })
  })

  test("an owner revalidating with a collaborator's ETag gets the whole row, uncached", async () => {
    h.level = 'read'
    const readerEtag = (await get()).headers.get('etag')!
    h.level = 'owner'
    const res = await get('', { 'if-none-match': readerEtag })
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect((await res.json()).cypherfixGithubToken).toBe(FAKE)
  })

  test('a person who cannot reach the project gets the same 404 with any ETag, and nothing is read', async () => {
    const ownerTag = tagOf(await (await get()).text())
    h.level = 'read'
    const readerEtag = (await get()).headers.get('etag')!
    h.level = null
    h.reads = 0
    const plain = await get()
    for (const tag of [ownerTag, readerEtag, `W/${readerEtag}`, '*']) {
      const res = await get('', { 'if-none-match': tag })
      expect(res.status).toBe(404)
      expect(await res.text()).toBe(await plain.clone().text())
      expect(res.headers.get('etag')).toBeNull()
    }
    expect(plain.status).toBe(404)
    expect(h.reads).toBe(0)
  })

  test('a weak copy of the tag still matches; * and a list without it do not', async () => {
    h.level = 'read'
    const etag = (await get()).headers.get('etag')!
    expect((await get('', { 'if-none-match': `"other", W/${etag}` })).status).toBe(304)
    expect((await get('', { 'if-none-match': '*' })).status).toBe(200)
    expect((await get('', { 'if-none-match': '"other", "another"' })).status).toBe(200)
  })
})

describe('?fields= narrows the reader view', () => {
  test('a reader gets exactly the names asked for, in the answer order, with its own ETag', async () => {
    h.level = 'read'
    const whole = await get()
    const res = await get('?fields=name,updatedAt,id')
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(Object.keys(body)).toEqual(['id', 'name', 'updatedAt'])
    expect(body).toEqual({ id: 'proj-1', name: 'p', updatedAt: '2026-11-30T10:00:00.000Z' })
    expect(whole.headers.get('etag')).toBeTruthy()
    expect(res.headers.get('etag')).not.toBe(whole.headers.get('etag'))
    // The whole answer's tag does not validate the selection, and the reverse.
    expect((await get('?fields=name,updatedAt,id', { 'if-none-match': whole.headers.get('etag')! })).status).toBe(200)
    expect((await get('', { 'if-none-match': res.headers.get('etag')! })).status).toBe(200)
    expect((await get('?fields=id,name,updatedAt', { 'if-none-match': res.headers.get('etag')! })).status).toBe(304)
  })

  test('a field the read view withholds is never returned, even when asked for by name', async () => {
    h.level = 'read'
    const res = await get('?fields=id,cypherfixGithubToken,graphqlAuthValue,roeClientContactEmail,httpxCustomHeaders,graphqlAuthHeader')
    expect(res.status).toBe(200)
    const text = await res.text()
    expect(text).not.toContain(FAKE)
    expect(text).not.toContain('client@example.com')
    expect(JSON.parse(text)).toEqual({ id: 'proj-1', graphqlAuthHeader: 'X-Graphql-Auth' })
  })

  test('the same selection reads the secrets for the owner, whose view holds them', async () => {
    const res = await get('?fields=id,cypherfixGithubToken')
    expect(await res.json()).toEqual({ id: 'proj-1', cypherfixGithubToken: FAKE })
    expect(res.headers.get('cache-control')).toBe('no-store')
  })

  test('the RoE document is never a field', async () => {
    const res = await get('?fields=id,roeDocumentData')
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ code: 'unknown_fields', unknown: ['roeDocumentData'] })
  })

  test('an unknown name is refused with 400 naming it; a malformed list with 400', async () => {
    const unknown = await get('?fields=id,notAColumn')
    expect(unknown.status).toBe(400)
    expect(await unknown.json()).toMatchObject({ code: 'unknown_fields', unknown: ['notAColumn'] })
    for (const q of ['?fields=', '?fields=,,', '?fields=id;drop', `?fields=${'a,'.repeat(201)}a`]) {
      const res = await get(q)
      expect(res.status, q).toBe(400)
      expect((await res.json()).code, q).toBe('invalid_fields')
    }
  })

  test('a stranger with ?fields= gets the guard 404, never the 400', async () => {
    h.level = null
    expect((await get('?fields=notAColumn')).status).toBe(404)
  })

  test('the names the GET adds beside the columns can be asked for', async () => {
    const body = await (await get('?fields=scopeGroups,tradecraftOff,user')).json()
    expect(Object.keys(body).sort()).toEqual(['scopeGroups', 'tradecraftOff', 'user'])
    expect(body.user).toEqual({ id: 'owner-1', name: 'Owner', email: 'owner@example.com' })
  })
})

describe('service callers are untouched', () => {
  test('the master key reads the whole row whatever ?fields= says, with no ETag and never a 304', async () => {
    const res = await get('?fields=id', { 'x-internal-key': MASTER, 'if-none-match': '*' })
    expect(res.status).toBe(200)
    expect(res.headers.get('etag')).toBeNull()
    const body = await res.json()
    expect(body.cypherfixGithubToken).toBe(FAKE)
    expect(body.name).toBe('p')
  })
})
