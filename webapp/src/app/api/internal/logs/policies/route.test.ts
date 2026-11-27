/**
 * GET /api/internal/logs/policies (LOGS_MANAGEMENT §7.1, CONTRACTS §8): the orchestrator reads each
 * project's 30 logging columns when it starts tracking a scan and before each retention sweep.
 * Only the internal key; at most 500 ids; `exists` for every id asked; the 30 columns selected by
 * name; no value outside its registry domain ever answered.
 *
 * The real isInternalRequest, middleware and registry; Prisma is a double that records each call.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'
import { fieldsWhere } from '@/lib/reconSettings/registry'

const KEY = 'internal-key-for-test'
const SCANNER_KEY = 'scanner-key-for-test'
vi.stubEnv('INTERNAL_API_KEY', KEY)
vi.stubEnv('SCANNER_API_KEY', SCANNER_KEY)
vi.stubEnv('AUTH_SECRET', 'b'.repeat(64))

const h = vi.hoisted(() => ({
  projects: [] as Array<Record<string, unknown> & { id: string }>,
  findMany: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({
  default: { project: { findMany: (...a: unknown[]) => h.findMany(...a) } },
}))

import { GET } from './route'

const PATH = '/api/internal/logs/policies'
const LOGGING = fieldsWhere(f => f.group === 'logging')
const LOGGING_KEYS = LOGGING.map(f => f.key)
const DEFAULTS = Object.fromEntries(LOGGING.map(f => [f.key, f.default]))

function req(query = '', headers: Record<string, string> = { 'x-internal-key': KEY }): NextRequest {
  return new NextRequest(`http://localhost:3000${PATH}${query}`, { method: 'GET', headers })
}
const ask = async (query = '', headers?: Record<string, string>) => {
  const res = await GET(req(query, headers))
  return [res.status, await res.json()] as const
}

/** A stored row: the defaults, with the overrides, plus a column the route must never return. */
const row = (id: string, overrides: Record<string, unknown> = {}) =>
  ({ id, ...DEFAULTS, cypherfixGithubToken: 'fake-token-never-answered', ...overrides })

beforeEach(() => {
  h.projects = []
  h.findMany.mockReset().mockImplementation(async ({ where, select }: { where?: { id: { in: string[] } }; select: Record<string, true> }) =>
    h.projects
      .filter(p => !where || where.id.in.includes(p.id))
      .map(p => Object.fromEntries(Object.keys(select).filter(k => k in p).map(k => [k, p[k]]))))
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('the internal key only', () => {
  test('no key, a wrong key or the scanner key: 401 and nothing read', async () => {
    for (const headers of [{}, { 'x-internal-key': 'nope' }, { 'x-internal-key': SCANNER_KEY }] as Record<string, string>[]) {
      const [status] = await ask('?projectIds=p1', headers)
      expect([headers, status]).toEqual([headers, 401])
    }
    expect(h.findMany).not.toHaveBeenCalled()
  })

  test('the middleware lets the key through on this GET alone, and never the scanner key', async () => {
    const { internalKeyRouteAllowed, scannerKeyRouteAllowed } = await import('@/middleware')
    expect(internalKeyRouteAllowed('GET', PATH)).toBe(true)
    expect(internalKeyRouteAllowed('POST', PATH)).toBe(false)
    expect(internalKeyRouteAllowed('GET', `${PATH}/x`)).toBe(false)
    expect(internalKeyRouteAllowed('GET', '/api/internal/logs/policiesx')).toBe(false)
    expect(scannerKeyRouteAllowed('GET', PATH)).toBe(false)
  })
})

describe('the query', () => {
  test.each([
    ['501 ids', `?projectIds=${Array.from({ length: 501 }, (_, i) => `p${i}`).join(',')}`],
    ['501 ids over two parameters', `?projectIds=${Array.from({ length: 300 }, (_, i) => `a${i}`).join(',')}&projectIds=${Array.from({ length: 201 }, (_, i) => `b${i}`).join(',')}`],
    ['an empty parameter', '?projectIds='],
    ['an empty id', '?projectIds=p1,,p2'],
    ['a 201-character id', `?projectIds=${'x'.repeat(201)}`],
    ['an unknown parameter', '?projectId=p1'],
    ['an unknown parameter beside the ids', '?projectIds=p1&all=1'],
  ])('%s: 400 and nothing read', async (_name, query) => {
    const [status, json] = await ask(query)
    expect(status).toBe(400)
    expect(json).toEqual({ error: 'Not a logging policy query', code: 'invalid_policy_query' })
    expect(h.findMany).not.toHaveBeenCalled()
  })

  test('500 ids of 200 characters are accepted, in one query by id', async () => {
    const ids = Array.from({ length: 500 }, (_, i) => String(i).padStart(200, 'x'))
    const [status] = await ask(`?projectIds=${ids.join(',')}`)
    expect(status).toBe(200)
    expect(h.findMany).toHaveBeenCalledTimes(1)
    expect(h.findMany.mock.calls[0][0].where).toEqual({ id: { in: ids } })
  })

  test('ids are deduplicated, across repeated parameters too', async () => {
    await ask('?projectIds=p1,p2,p1&projectIds=p2,p3')
    expect(h.findMany.mock.calls[0][0].where).toEqual({ id: { in: ['p1', 'p2', 'p3'] } })
  })

  test('the 30 logging columns are selected by name, and nothing else but the id', async () => {
    await ask('?projectIds=p1')
    await ask('')
    for (const [args] of h.findMany.mock.calls) {
      expect(Object.keys(args.select).sort()).toEqual(['id', ...LOGGING_KEYS].sort())
      expect(Object.values(args.select).every(v => v === true)).toBe(true)
    }
    expect(LOGGING_KEYS).toHaveLength(30)
  })

  test('no ids: every project, unfiltered', async () => {
    h.projects = [row('p1'), row('p2', { logGvmEnabled: false })]
    const [status, json] = await ask('')
    expect(status).toBe(200)
    expect(h.findMany.mock.calls[0][0]).not.toHaveProperty('where')
    expect(Object.keys(json.projects)).toEqual(['p1', 'p2'])
    expect(json.projects.p2.logGvmEnabled).toBe(false)
  })
})

describe('the answer', () => {
  test('every id asked is answered: exists with the 30 fields, or exists false and nothing else', async () => {
    h.projects = [row('p1', { logReconLevel: 'debug', logAgentRetentionDays: 0, logTriageEnabled: false })]
    const [status, json] = await ask('?projectIds=p1,p-gone')
    expect(status).toBe(200)
    expect(json).toEqual({
      projects: {
        p1: { exists: true, ...DEFAULTS, logReconLevel: 'debug', logAgentRetentionDays: 0, logTriageEnabled: false },
        'p-gone': { exists: false },
      },
    })
    expect(Object.keys(json.projects.p1).sort()).toEqual(['exists', ...LOGGING_KEYS].sort())
    expect(JSON.stringify(json)).not.toContain('fake-token-never-answered')
  })

  test('a value outside its domain is never answered: defaults for switches and levels, retentions clamped', async () => {
    h.projects = [row('p1', {
      logReconEnabled: 'false', logGvmEnabled: null,
      logReconLevel: 'TRACE', logAgentLevel: '', logCodefixLevel: 7,
      logReconRetentionDays: 99999, logGvmRetentionDays: -4, logAgentRetentionDays: 'forever',
      logTriageRetentionDays: Number.NaN, logCodefixRetentionDays: 12.7,
    })]
    const [, json] = await ask('?projectIds=p1')
    expect(json.projects.p1).toMatchObject({
      logReconEnabled: true, logGvmEnabled: true,
      logReconLevel: 'normal', logAgentLevel: 'normal', logCodefixLevel: 'normal',
      logReconRetentionDays: 3650, logGvmRetentionDays: 0, logAgentRetentionDays: 30,
      logTriageRetentionDays: 30, logCodefixRetentionDays: 12,
    })
    for (const f of LOGGING) {
      const v = json.projects.p1[f.key]
      if (f.type === 'boolean') expect(typeof v, f.key).toBe('boolean')
      else if (f.values) expect(f.values, f.key).toContain(v)
      else expect(Number.isInteger(v) && v >= f.bounds!.min && v <= f.bounds!.max, f.key).toBe(true)
    }
  })

  test('an id named like an object property stays a key of the answer', async () => {
    const [, json] = await ask('?projectIds=__proto__,constructor')
    expect(Object.keys(json.projects)).toEqual(['__proto__', 'constructor'])
    expect(Object.getOwnPropertyDescriptor(json.projects, '__proto__')?.value).toEqual({ exists: false })
  })

  test('a database failure answers a fixed sentence and the code, never the message', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    h.findMany.mockRejectedValue(Object.assign(new Error('relation "projects" ... p-secret'), { code: 'P1001' }))
    const [status, json] = await ask('?projectIds=p-secret')
    expect(status).toBe(500)
    expect(json).toEqual({ error: 'Could not read the logging policies', code: 'P1001' })
  })
})
