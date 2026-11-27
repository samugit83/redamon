/**
 * POST /api/internal/logs/lookup (LOGS_MANAGEMENT §7.1, CONTRACTS §6): the orchestrator's log service
 * asks which agent sessions still have a conversation (and in which project) and which projects still
 * exist, before its migration and sweeps move or delete their files.
 *
 * The real isInternalRequest and middleware; Prisma is a double that records each call.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'

const KEY = 'internal-key-for-test'
const SCANNER_KEY = 'scanner-key-for-test'
vi.stubEnv('INTERNAL_API_KEY', KEY)
vi.stubEnv('SCANNER_API_KEY', SCANNER_KEY)
vi.stubEnv('AUTH_SECRET', 'b'.repeat(64))

const h = vi.hoisted(() => ({
  conversations: [] as { sessionId: string; projectId: string }[],
  projects: [] as { id: string }[],
  conversationFindMany: vi.fn(),
  projectFindMany: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    conversation: { findMany: (...a: unknown[]) => h.conversationFindMany(...a) },
    project: { findMany: (...a: unknown[]) => h.projectFindMany(...a) },
  },
}))

import { POST } from './route'

const PATH = '/api/internal/logs/lookup'

function req(body: unknown, headers: Record<string, string> = { 'x-internal-key': KEY }): NextRequest {
  return new NextRequest(`http://localhost:3000${PATH}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  })
}
const ask = async (body: unknown, headers?: Record<string, string>) => {
  const res = await POST(req(body, headers))
  return [res.status, await res.json()] as const
}

beforeEach(() => {
  h.conversations = []
  h.projects = []
  h.conversationFindMany.mockReset().mockImplementation(async ({ where }: { where: { sessionId: { in: string[] } } }) =>
    h.conversations.filter(c => where.sessionId.in.includes(c.sessionId)))
  h.projectFindMany.mockReset().mockImplementation(async ({ where }: { where: { id: { in: string[] } } }) =>
    h.projects.filter(p => where.id.in.includes(p.id)))
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('the internal key only', () => {
  test('no key, a wrong key or the scanner key: 401 and nothing read', async () => {
    for (const headers of [{}, { 'x-internal-key': 'nope' }, { 'x-internal-key': SCANNER_KEY }] as Record<string, string>[]) {
      const [status] = await ask({ sessionIds: ['s1'], projectIds: ['p1'] }, headers)
      expect([headers, status]).toEqual([headers, 401])
    }
    expect(h.conversationFindMany).not.toHaveBeenCalled()
    expect(h.projectFindMany).not.toHaveBeenCalled()
  })

  test('the middleware lets the key through on this POST alone, and never the scanner key', async () => {
    const { internalKeyRouteAllowed, scannerKeyRouteAllowed } = await import('@/middleware')
    expect(internalKeyRouteAllowed('POST', PATH)).toBe(true)
    expect(internalKeyRouteAllowed('GET', PATH)).toBe(false)
    expect(internalKeyRouteAllowed('POST', `${PATH}/x`)).toBe(false)
    expect(internalKeyRouteAllowed('POST', '/api/internal/logs')).toBe(false)
    expect(scannerKeyRouteAllowed('POST', PATH)).toBe(false)
  })
})

describe('the body', () => {
  test.each([
    ['not JSON', '{'],
    ['an array', [['s1']]],
    ['null', null],
    ['sessionIds not an array', { sessionIds: 's1' }],
    ['projectIds not an array', { projectIds: { p1: true } }],
    ['a null array', { sessionIds: null }],
    ['501 entries', { sessionIds: Array.from({ length: 501 }, (_, i) => `s${i}`) }],
    ['an empty string', { projectIds: ['p1', ''] }],
    ['a 201-character string', { sessionIds: ['x'.repeat(201)] }],
    ['a number', { projectIds: [1] }],
    ['an unknown key', { sessionIds: ['s1'], sessionId: ['s2'] }],
  ])('%s: 400 and nothing read', async (_name, body) => {
    const [status, json] = await ask(body)
    expect(status).toBe(400)
    expect(json).toEqual({ error: 'Not a log owner lookup', code: 'invalid_lookup' })
    expect(h.conversationFindMany).not.toHaveBeenCalled()
    expect(h.projectFindMany).not.toHaveBeenCalled()
  })

  test('500 entries of 200 characters are accepted', async () => {
    const ids = Array.from({ length: 500 }, (_, i) => String(i).padStart(200, 'x'))
    const [status] = await ask({ sessionIds: ids, projectIds: ids })
    expect(status).toBe(200)
  })
})

describe('the answer', () => {
  test('sessions maps only the sessions with a conversation; projects answers every project asked', async () => {
    h.conversations = [{ sessionId: 's1', projectId: 'p1' }, { sessionId: 's3', projectId: 'p2' }]
    h.projects = [{ id: 'p1' }]
    const [status, json] = await ask({ sessionIds: ['s1', 's2', 's3'], projectIds: ['p1', 'p-gone'] })
    expect(status).toBe(200)
    expect(json).toEqual({ sessions: { s1: 'p1', s3: 'p2' }, projects: { p1: true, 'p-gone': false } })
  })

  test('one query per table, by the ids asked (deduplicated), selecting ids only', async () => {
    await ask({ sessionIds: ['s1', 's1', 's2'], projectIds: ['p1', 'p1'] })
    expect(h.conversationFindMany.mock.calls).toEqual([[{
      where: { sessionId: { in: ['s1', 's2'] } },
      select: { sessionId: true, projectId: true },
    }]])
    expect(h.projectFindMany.mock.calls).toEqual([[{ where: { id: { in: ['p1'] } }, select: { id: true } }]])
  })

  test('both arrays are optional: a table not asked about is not read', async () => {
    h.projects = [{ id: 'p1' }]
    expect(await ask({ projectIds: ['p1'] })).toEqual([200, { sessions: {}, projects: { p1: true } }])
    expect(h.conversationFindMany).not.toHaveBeenCalled()
    h.projectFindMany.mockClear()
    expect(await ask({ sessionIds: [] })).toEqual([200, { sessions: {}, projects: {} }])
    expect(await ask({})).toEqual([200, { sessions: {}, projects: {} }])
    expect(h.conversationFindMany).not.toHaveBeenCalled()
    expect(h.projectFindMany).not.toHaveBeenCalled()
  })

  test('an id named like an object property stays a key of the answer', async () => {
    h.conversations = [{ sessionId: '__proto__', projectId: 'p1' }]
    const [, json] = await ask({ sessionIds: ['__proto__'], projectIds: ['constructor'] })
    expect(Object.keys(json.sessions)).toEqual(['__proto__'])
    expect(Object.getOwnPropertyDescriptor(json.sessions, '__proto__')?.value).toBe('p1')
    expect(json.projects).toEqual({ constructor: false })
  })

  test('a database failure answers a fixed sentence and the code, never the message', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    h.projectFindMany.mockRejectedValue(Object.assign(new Error('relation "projects" ... p-secret'), { code: 'P1001' }))
    const [status, json] = await ask({ projectIds: ['p-secret'] })
    expect(status).toBe(500)
    expect(json).toEqual({ error: 'Could not look up the owners of the logs', code: 'P1001' })
  })
})
