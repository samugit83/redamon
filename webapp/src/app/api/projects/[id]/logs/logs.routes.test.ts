/**
 * The project log routes (LOGS_MANAGEMENT §7.1, §9.3, §14.5): the list and the delete, one log's
 * content, its download, and the zip of several.
 *
 * The guard is a double (its own tests prove the permission and level decisions; the manifest and
 * the live matrix pin which permission each handler asks); the orchestrator calls are doubles; the
 * agent predicate is the real readableConversationsWhere and joins.ts over an in-memory conversation
 * table and the real switches, so "who reads which chat log" is decided here exactly as in
 * production. The audit row goes through the real auditedTransaction and writeAuditTx into a
 * transaction double.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'
import { conversation, conversationTable, type ConversationRow } from '@/lib/logs/__testing__/conversationTable'

const h = vi.hoisted(() => ({
  policy: { enabled: true, maxLevel: 'write' } as Record<string, unknown>,
  rows: [] as unknown[],
  order: [] as string[],
  requirePermission: vi.fn(),
  auditCreate: vi.fn(),
  list: vi.fn(),
  del: vi.fn(),
  content: vi.fn(),
  download: vi.fn(),
  zip: vi.fn(),
}))
const table = conversationTable(() => h.rows as ConversationRow[])

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: (...a: unknown[]) => h.requirePermission(...a),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    instanceSettings: { findUnique: async () => ({ sharingPolicy: h.policy }) },
    projectAccessPolicy: { findUnique: async () => null },
    conversation: { findMany: (...a: [never]) => table.findMany(...a) },
    triageRun: { findMany: async () => [] },
    remediation: { findMany: async () => [] },
    user: { findMany: async () => [] },
    $transaction: async (fn: (tx: unknown) => Promise<unknown>) => fn({ auditLog: { create: (...a: unknown[]) => h.auditCreate(...a) } }),
  },
}))
vi.mock('@/lib/authz/projectAccess', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/projectAccess')>()),
  projectAccess: async () => null,
}))
vi.mock('@/lib/logs/orchestratorLogs', async (orig) => ({
  ...(await orig<typeof import('@/lib/logs/orchestratorLogs')>()),
  listProjectLogs: (...a: unknown[]) => h.list(...a),
  deleteLogEntries: (...a: unknown[]) => h.del(...a),
  openLogContent: (...a: unknown[]) => h.content(...a),
  openLogDownload: (...a: unknown[]) => h.download(...a),
  openLogsZip: (...a: unknown[]) => h.zip(...a),
}))

import { setFlagsForTests } from '@/lib/authz/flags'
import { clearSharingPolicyCacheForTests } from '@/lib/authz/sharingPolicy'
import type { ProjectAccess } from '@/lib/authz/projectAccess'
import { routeKey } from '@/lib/logs/ids'
import { OrchestratorLogsError, type OrchestratorLogEntry } from '@/lib/logs/orchestratorLogs'
import * as listRoute from './route'
import * as contentRoute from './[group]/[stem]/route'
import * as downloadRoute from './[group]/[stem]/download/route'
import * as zipRoute from './zip/route'

const P = 'p1'
const project = { id: P, userId: 'owner' }
const OWNER: ProjectAccess = { project, level: 'owner', toggles: { rawData: true }, via: 'owner' }
// A Read share with Raw data: below W+A (agent:chat), so requireConversationRead would refuse it its own chat.
const READ_RAW: ProjectAccess = { project, level: 'read', toggles: { rawData: true }, via: 'share' }

const KEY_VIEWER = 's-viewer'
const KEY_HASHED = routeKey('chat.viewer/2')
const KEY_SHARED = 's-shared'
const KEY_PRIVATE = 's-private'
const KEY_RUNNING = 's-running'

function allow(access: ProjectAccess, viewer: string, real = viewer) {
  h.requirePermission.mockImplementation(async (_r: unknown, permission: string) => ({
    session: { userId: real, role: 'standard' }, principal: { id: real }, actingAs: real === viewer ? null : { id: viewer },
    effective: { userId: viewer }, permission, capabilities: new Set([permission]), access,
  }))
}

const listed = (group: OrchestratorLogEntry['group'], stem: string, more: Partial<OrchestratorLogEntry> = {}): OrchestratorLogEntry =>
  ({ id: `${group}/${stem}`, group, stem, bytes: 10, inUse: false, compressed: false, detail: 'none', meta: null, ...more })

const LISTED = [
  listed('recon', '20261122T100000Z_r1', { bytes: 300 }),
  listed('triage', '20261121T080000Z_t1', { bytes: 20 }),
  listed('agent', KEY_VIEWER, { bytes: 1000 }),
  listed('agent', KEY_HASHED, { bytes: 5 }),
  listed('agent', KEY_SHARED),
  listed('agent', KEY_PRIVATE),
  listed('agent', KEY_RUNNING),
]

const params = <T extends Record<string, string>>(extra = {} as T) => ({ params: Promise.resolve({ id: P, ...extra }) })
const url = (path: string) => `http://x/api/projects/${P}/logs${path}`
const get = (path = '', init: RequestInit = {}) => new NextRequest(url(path), init as never)
const send = (method: string, path: string, body: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(url(path), { method, headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })

const listGET = () => listRoute.GET(get(), params())
const read = (group: string, stem: string, query = '') => contentRoute.GET(get(`/${group}/${stem}${query}`), params({ group, stem }))
const download = (group: string, stem: string, query = '') => downloadRoute.GET(get(`/${group}/${stem}/download${query}`), params({ group, stem }))
const zip = (body: unknown, headers?: Record<string, string>) => zipRoute.POST(send('POST', '/zip', body, headers), params())
const del = (body: unknown, headers?: Record<string, string>) => listRoute.DELETE(send('DELETE', '', body, headers), params())

const textAnswer = (body: string, headers: Record<string, string> = {}) =>
  new Response(body, { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...headers } })

beforeEach(() => {
  h.policy = { enabled: true, maxLevel: 'write' }
  h.rows = [
    conversation({ id: 'c-viewer', userId: 'viewer', sessionId: KEY_VIEWER, title: 'My chat' }),
    conversation({ id: 'c-hashed', userId: 'viewer', sessionId: 'chat.viewer/2' }),
    conversation({ id: 'c-shared', userId: 'alice', sessionId: KEY_SHARED, shared: true }),
    conversation({ id: 'c-private', userId: 'bob', sessionId: KEY_PRIVATE }),
    conversation({ id: 'c-running', userId: 'viewer', sessionId: KEY_RUNNING, agentRunning: true }),
  ]
  h.order = []
  h.requirePermission.mockReset()
  allow(READ_RAW, 'viewer')
  h.auditCreate.mockReset().mockImplementation(async ({ data }: { data: unknown }) => { h.order.push('audit'); return data })
  h.list.mockReset().mockImplementation(async () => { h.order.push('list'); return { available: true, usageBytes: 4096, entries: LISTED } })
  h.del.mockReset().mockImplementation(async (_p: string, ids: string[]) => { h.order.push('delete'); return { deleted: ids, refused: [] } })
  h.content.mockReset().mockResolvedValue(textAnswer('line 1\nline 2\n', { 'X-Log-Next-Offset': '14' }))
  h.download.mockReset().mockResolvedValue(new Response('log text', { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': '8' } }))
  h.zip.mockReset().mockResolvedValue(new Response('PK', { status: 200, headers: { 'Content-Type': 'application/zip' } }))
  table.findMany.mockClear()
  clearSharingPolicyCacheForTests()
  setFlagsForTests({ identity: true, permissions: true, sharing: true, sharingWrite: true })
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'info').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  setFlagsForTests(null)
  vi.restoreAllMocks()
})

const nothingReached = () => {
  for (const f of [h.list, h.del, h.content, h.download, h.zip, h.auditCreate, table.findMany]) expect(f).not.toHaveBeenCalled()
}

describe('the guard comes first', () => {
  test.each([
    ['GET the list', listGET, 'logs:read'],
    ['GET the content', () => read('recon', 'r1'), 'logs:read'],
    ['GET the download', () => download('recon', 'r1'), 'logs:read'],
    ['POST the zip', () => zip({ ids: ['recon/r1'] }), 'logs:read'],
    ['DELETE', () => del({ ids: ['recon/r1'] }), 'logs:delete'],
  ])('%s asks %s on the project, literally; its refusal is the answer and nothing else runs', async (_what, call, permission) => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Not found' }, { status: 404 }))
    const res = await call()
    expect([res.status, await res.json()]).toEqual([404, { error: 'Not found' }])
    expect(h.requirePermission).toHaveBeenCalledTimes(1)
    expect(h.requirePermission.mock.calls[0].slice(1)).toEqual([permission, { projectId: P }])
    nothingReached()
  })

  test('a 403 below the level is passed through (one who reaches the project)', async () => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Raw data', code: 'forbidden', permission: 'logs:read' }, { status: 403 }))
    expect((await listGET()).status).toBe(403)
    nothingReached()
  })

  test('a cross-origin zip or delete is refused after the guard, before the body or any read', async () => {
    for (const call of [() => zip({ ids: ['recon/r1'] }, { origin: 'https://other.example' }), () => del({ ids: ['recon/r1'] }, { origin: 'https://other.example' })]) {
      const res = await call()
      expect([res.status, (await res.json()).code]).toEqual([403, 'cross_origin'])
    }
    expect(h.requirePermission).toHaveBeenCalledTimes(2)
    nothingReached()
  })

  test('the guard refuses before the origin is judged: a stranger from another site gets the 404', async () => {
    h.requirePermission.mockResolvedValue(NextResponse.json({ error: 'Not found' }, { status: 404 }))
    expect((await del({ ids: ['recon/r1'] }, { origin: 'https://other.example' })).status).toBe(404)
  })

  test('a same-origin request passes the origin check', async () => {
    expect((await zip({ ids: ['recon/r1'] }, { origin: 'http://x', host: 'x' })).status).toBe(200)
  })
})

describe('GET the list', () => {
  test('every scan and triage entry, and the agent entries of the chats the reader may read', async () => {
    const res = await listGET()
    expect(res.status).toBe(200)
    expect(res.headers.get('Cache-Control')).toBe('no-store')
    const body = await res.json()
    expect([body.projectId, body.available, body.usageBytes]).toEqual([P, true, 4096])
    expect(body.entries.map((e: { id: string }) => e.id).sort()).toEqual([
      'recon/20261122T100000Z_r1', 'triage/20261121T080000Z_t1',
      `agent/${KEY_VIEWER}`, `agent/${KEY_HASHED}`, `agent/${KEY_SHARED}`, `agent/${KEY_RUNNING}`,
    ].sort())
    expect(h.list).toHaveBeenCalledWith(P)
    const mine = body.entries.find((e: { id: string }) => e.id === `agent/${KEY_VIEWER}`)
    expect(mine).toMatchObject({ conversationId: 'c-viewer', title: 'My chat', by: 'viewer name', inUse: false })
    expect(body.entries.find((e: { id: string }) => e.id === `agent/${KEY_RUNNING}`)).toMatchObject({ inUse: true, status: 'running' })
  })

  test('the list and the read agree for an author below W+A: each listed chat opens, the hidden one is 404', async () => {
    const body = await (await listGET()).json()
    for (const e of body.entries.filter((x: { group: string }) => x.group === 'agent')) {
      expect([e.id, (await read('agent', e.stem)).status]).toEqual([e.id, 200])
    }
    const hidden = await read('agent', KEY_PRIVATE)
    expect([hidden.status, await hidden.json()]).toEqual([404, { error: 'Log not found', code: 'not_found' }])
  })

  test('the orchestrator failing answers through its code, never its text', async () => {
    h.list.mockRejectedValue(new OrchestratorLogsError(503, 'logs_unavailable'))
    const res = await listGET()
    expect([res.status, await res.json()]).toEqual([503, { error: 'Could not list the project logs', code: 'logs_unavailable', upstreamStatus: 503 }])
    h.list.mockRejectedValue(Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }) }))
    const down = await listGET()
    expect([down.status, (await down.json()).code]).toEqual([503, 'orchestrator_unreachable'])
  })

  test('a failure of its own answers the fixed sentence with a code', async () => {
    table.findMany.mockRejectedValueOnce(Object.assign(new Error('Timed out fetching a new connection SELECT secret'), { code: 'P2024' }))
    const res = await listGET()
    expect([res.status, await res.json()]).toEqual([500, { error: 'Could not list the project logs', code: 'P2024' }])
  })
})

describe('GET the content', () => {
  test('text/plain with nosniff and the next offset; the range and the request\'s signal go to the orchestrator', async () => {
    const req = get('/recon/20261122T100000Z_r1?offset=100&limit=4096')
    const res = await contentRoute.GET(req, params({ group: 'recon', stem: '20261122T100000Z_r1' }))
    expect(res.status).toBe(200)
    expect(res.headers.get('Content-Type')).toBe('text/plain; charset=utf-8')
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
    expect(res.headers.get('X-Log-Next-Offset')).toBe('14')
    expect(res.headers.get('Content-Disposition')).toBeNull()
    expect(await res.text()).toBe('line 1\nline 2\n')
    expect(h.content).toHaveBeenCalledWith(P, 'recon', '20261122T100000Z_r1', { offset: 100, limit: 4096 }, req.signal)
    // A scan entry needs no chat: nothing about conversations is read.
    expect(table.findMany).not.toHaveBeenCalled()
  })

  test('an orchestrator answer that is not text still goes out as text/plain; a bad next offset is dropped', async () => {
    h.content.mockResolvedValue(new Response('<script>x</script>', { status: 200, headers: { 'Content-Type': 'text/html', 'X-Log-Next-Offset': '1e9' } }))
    const res = await read('recon', 'r1', '?tail=10')
    expect(res.headers.get('Content-Type')).toBe('text/plain; charset=utf-8')
    expect(res.headers.get('X-Log-Next-Offset')).toBeNull()
    expect(h.content.mock.calls[0][3]).toEqual({ tail: 10 })
  })

  test.each([
    ['?tail=0', 'tail'], ['?tail=5001', 'tail'], ['?tail=1&offset=0', 'tail'], ['?tail=x', 'tail'],
    ['?offset=-1', 'offset'], ['?offset=1.5', 'offset'], ['?limit=0', 'limit'], [`?limit=${2 * 1024 * 1024 + 1}`, 'limit'],
  ])('%s is refused (field %s), before any call', async (query, field) => {
    const res = await read('recon', 'r1', query)
    expect([res.status, (await res.json()).field]).toEqual([400, field])
    expect(h.content).not.toHaveBeenCalled()
  })

  test('the bounds themselves pass', async () => {
    expect((await read('recon', 'r1', '?tail=5000')).status).toBe(200)
    expect((await read('recon', 'r1', `?offset=0&limit=${2 * 1024 * 1024}`)).status).toBe(200)
  })

  test.each([['system', 'agent'], ['recon', 'a.b'], ['recon', 'x'.repeat(161)], ['unassigned', 's']])('the id %s/%s is invalid: 400, nothing sent', async (group, stem) => {
    const res = await read(group, stem)
    expect([res.status, await res.json()]).toEqual([400, { error: 'Invalid log id', code: 'invalid_id' }])
    expect(h.content).not.toHaveBeenCalled()
  })

  test('a hashed stem maps only through routeKey: its key opens, the lossy form of the session id does not', async () => {
    expect((await read('agent', KEY_HASHED)).status).toBe(200)
    expect(h.content.mock.calls[0].slice(0, 3)).toEqual([P, 'agent', KEY_HASHED])
    expect((await read('agent', 'chat_viewer_2')).status).toBe(404)
    expect(h.content).toHaveBeenCalledTimes(1)
  })

  test('another person\'s chat is the same 404 as a log that does not exist', async () => {
    const hidden = await read('agent', KEY_PRIVATE)
    h.content.mockRejectedValue(new OrchestratorLogsError(404, 'not_found'))
    const missing = await read('agent', KEY_VIEWER)
    expect([hidden.status, await hidden.json()]).toEqual([missing.status, await missing.json()])
    expect(h.content).toHaveBeenCalledTimes(1)
  })
})

describe('GET the download', () => {
  test('an attachment with nosniff and no Range, named here: <stem>.log', async () => {
    const req = get('/recon/20261122T100000Z_r1/download')
    const res = await downloadRoute.GET(req, params({ group: 'recon', stem: '20261122T100000Z_r1' }))
    expect(res.status).toBe(200)
    expect(res.headers.get('Content-Disposition')).toMatch(/^attachment; filename="20261122T100000Z_r1\.log"/)
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
    expect(res.headers.get('Accept-Ranges')).toBe('none')
    expect(res.headers.get('Content-Length')).toBe('8')
    expect(await res.text()).toBe('log text')
    expect(h.download).toHaveBeenCalledWith(P, 'recon', '20261122T100000Z_r1', false, req.signal)
  })

  test('a compressed log is <stem>.log.gz; bundle=1 is <group>_<stem>.zip, whatever the orchestrator names it', async () => {
    h.download.mockResolvedValue(new Response('gz', { status: 200, headers: { 'Content-Type': 'application/gzip', 'Content-Disposition': 'attachment; filename="../../evil.html"' } }))
    const gz = await download('gvm', 'g1')
    expect(gz.headers.get('Content-Disposition')).toMatch(/^attachment; filename="g1\.log\.gz"/)
    h.download.mockResolvedValue(new Response('PK', { status: 200, headers: { 'Content-Type': 'application/zip' } }))
    const bundle = await download('gvm', 'g1', '?bundle=1')
    expect(bundle.headers.get('Content-Disposition')).toMatch(/^attachment; filename="gvm_g1\.zip"/)
    expect(h.download.mock.calls[1][3]).toBe(true)
  })

  test('bundle must be 0 or 1', async () => {
    const res = await download('recon', 'r1', '?bundle=yes')
    expect([res.status, (await res.json()).field]).toEqual([400, 'bundle'])
    expect(h.download).not.toHaveBeenCalled()
  })

  test("another person's chat log is 404, nothing sent", async () => {
    expect((await download('agent', KEY_PRIVATE)).status).toBe(404)
    expect(h.download).not.toHaveBeenCalled()
  })
})

describe('POST the zip', () => {
  test("the readable ids, once each, streamed as an attachment; the request's signal goes to the orchestrator", async () => {
    const req = send('POST', '/zip', { ids: ['recon/20261122T100000Z_r1', `agent/${KEY_SHARED}`, 'recon/20261122T100000Z_r1'] })
    const res = await zipRoute.POST(req, params())
    expect(res.status).toBe(200)
    expect(res.headers.get('Content-Disposition')).toMatch(/^attachment; filename="logs_p1\.zip"/)
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
    expect(res.headers.get('Content-Type')).toBe('application/zip')
    expect(h.zip).toHaveBeenCalledTimes(1)
    expect(h.zip.mock.calls[0]).toHaveLength(3)
    expect(h.zip.mock.calls[0][0]).toBe(P)
    expect(h.zip.mock.calls[0][1]).toEqual(['recon/20261122T100000Z_r1', `agent/${KEY_SHARED}`])
    // A browser that leaves closes the orchestrator's generator: the very signal of the request, not a copy.
    expect(h.zip.mock.calls[0][2]).toBe(req.signal)
  })

  test('one unreadable agent id fails the whole request with 404 before any byte', async () => {
    const res = await zip({ ids: ['recon/20261122T100000Z_r1', `agent/${KEY_VIEWER}`, `agent/${KEY_PRIVATE}`] })
    expect([res.status, await res.json()]).toEqual([404, { error: 'Log not found', code: 'not_found' }])
    expect(h.zip).not.toHaveBeenCalled()
  })

  test.each([
    ['no ids', {}], ['an empty list', { ids: [] }], ['not a list', { ids: 'recon/r1' }], ['a number', { ids: [1] }],
    ['501 ids', { ids: Array.from({ length: 501 }, (_, i) => `recon/r${i}`) }],
  ])('%s: 400 field ids', async (_what, body) => {
    const res = await zip(body)
    expect([res.status, (await res.json()).field]).toEqual([400, 'ids'])
    expect(h.zip).not.toHaveBeenCalled()
  })

  test('a malformed id fails the whole zip with invalid_id', async () => {
    const res = await zip({ ids: ['recon/r1', 'recon/../x'] })
    expect([res.status, (await res.json()).code]).toEqual([400, 'invalid_id'])
    expect(h.zip).not.toHaveBeenCalled()
  })

  test('the orchestrator\'s 404 for an id that does not exist is the same 404', async () => {
    h.zip.mockRejectedValue(new OrchestratorLogsError(404, 'not_found'))
    const res = await zip({ ids: ['recon/gone'] })
    expect([res.status, await res.json()]).toEqual([404, { error: 'Log not found', code: 'not_found' }])
  })

  test('a JSON body only: a form post is 415', async () => {
    const res = await zipRoute.POST(new NextRequest(url('/zip'), { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'ids=recon/r1' }), params())
    expect(res.status).toBe(415)
  })
})

describe('DELETE', () => {
  test('without ids: 400 after the permission check, before the list, the audit row or any delete', async () => {
    allow(OWNER, 'owner')
    const res = await del({})
    expect([res.status, await res.json()]).toEqual([400, { error: 'ids must be a list of 1 to 500 log ids', code: 'invalid_request', field: 'ids' }])
    expect(h.requirePermission).toHaveBeenCalledTimes(1)
    expect(h.order).toEqual([])
    nothingReached()
  })

  test('the audit row first, then the orchestrator delete; the row names the ids, groups and bytes', async () => {
    allow(OWNER, 'owner')
    const res = await del({ ids: ['recon/20261122T100000Z_r1', 'triage/20261121T080000Z_t1'] })
    expect([res.status, await res.json()]).toEqual([200, { deleted: ['recon/20261122T100000Z_r1', 'triage/20261121T080000Z_t1'], refused: [] }])
    expect(h.order).toEqual(['list', 'audit', 'delete'])
    expect(h.auditCreate).toHaveBeenCalledWith({
      data: {
        actorId: 'owner', action: 'project.logs.delete', targetType: 'project', targetId: P, projectId: P, permission: 'logs:delete', source: 'api',
        before: { ids: ['recon/20261122T100000Z_r1', 'triage/20261121T080000Z_t1'], groups: ['recon', 'triage'], bytes: 320 },
      },
    })
    expect(h.del).toHaveBeenCalledWith(P, ['recon/20261122T100000Z_r1', 'triage/20261121T080000Z_t1'])
  })

  test('a failed audit row means no delete', async () => {
    allow(OWNER, 'owner')
    h.auditCreate.mockRejectedValue(Object.assign(new Error('insert failed'), { code: 'P1001' }))
    const res = await del({ ids: ['recon/20261122T100000Z_r1'] })
    expect([res.status, await res.json()]).toEqual([500, { error: 'Could not delete the project logs', code: 'P1001' }])
    expect(h.del).not.toHaveBeenCalled()
  })

  test('under act-as the row names the admin and the account acted as', async () => {
    allow(OWNER, 'owner', 'admin')
    await del({ ids: ['recon/20261122T100000Z_r1'] })
    expect(h.auditCreate.mock.calls[0][0].data).toMatchObject({ actorId: 'admin', onBehalfOfUserId: 'owner' })
  })

  test('a chat whose agent runs is refused: 409 when that refuses every id, nothing written', async () => {
    const res = await del({ ids: [`agent/${KEY_RUNNING}`] })
    expect([res.status, await res.json()]).toMatchObject([409, { code: 'log_in_use', refused: [{ id: `agent/${KEY_RUNNING}`, reason: 'log_in_use' }] }])
    expect(h.auditCreate).not.toHaveBeenCalled()
    expect(h.del).not.toHaveBeenCalled()
  })

  test('only ids the caller can list are sent; the others are refused per id, the orchestrator\'s refusals passed through', async () => {
    h.del.mockImplementation(async () => { h.order.push('delete'); return { deleted: [`agent/${KEY_VIEWER}`], refused: [{ id: 'recon/20261122T100000Z_r1', reason: 'log_in_use' }] } })
    const res = await del({ ids: ['recon/20261122T100000Z_r1', `agent/${KEY_VIEWER}`, `agent/${KEY_RUNNING}`, `agent/${KEY_PRIVATE}`, 'recon/not-listed', 'nope'] })
    expect([res.status, await res.json()]).toEqual([200, {
      deleted: [`agent/${KEY_VIEWER}`],
      refused: [
        { id: `agent/${KEY_RUNNING}`, reason: 'log_in_use' },
        { id: `agent/${KEY_PRIVATE}`, reason: 'not_found' },
        { id: 'recon/not-listed', reason: 'not_found' },
        { id: 'nope', reason: 'invalid_id' },
        { id: 'recon/20261122T100000Z_r1', reason: 'log_in_use' },
      ],
    }])
    expect(h.del).toHaveBeenCalledWith(P, ['recon/20261122T100000Z_r1', `agent/${KEY_VIEWER}`])
    expect(h.auditCreate.mock.calls[0][0].data.before).toEqual({ ids: ['recon/20261122T100000Z_r1', `agent/${KEY_VIEWER}`], groups: ['agent', 'recon'], bytes: 1300 })
  })

  test('nothing the caller can list: 200 with the refusals, no row, no delete', async () => {
    const res = await del({ ids: [`agent/${KEY_PRIVATE}`] })
    expect([res.status, await res.json()]).toEqual([200, { deleted: [], refused: [{ id: `agent/${KEY_PRIVATE}`, reason: 'not_found' }] }])
    expect(h.auditCreate).not.toHaveBeenCalled()
    expect(h.del).not.toHaveBeenCalled()
  })

  test('the delete failing after the row answers its code; the row stays', async () => {
    allow(OWNER, 'owner')
    h.del.mockRejectedValue(new DOMException('slow', 'TimeoutError'))
    const res = await del({ ids: ['recon/20261122T100000Z_r1'] })
    expect([res.status, (await res.json()).code]).toEqual([504, 'orchestrator_timeout'])
    expect(h.order).toEqual(['list', 'audit'])
  })
})

describe('an admin acting as a collaborator (§9.2)', () => {
  test("the effective user's chats decide, never the signed-in admin's: in the list, the read, the download and the zip", async () => {
    h.rows = [...h.rows as ConversationRow[], conversation({ id: 'c-admin', userId: 'admin', sessionId: 's-admin' })]
    h.list.mockImplementation(async () => ({ available: true, usageBytes: 1, entries: [...LISTED, listed('agent', 's-admin')] }))
    // Signed in as `admin`, acting as `viewer`: the guard answers the viewer's share at Read with Raw data.
    allow(READ_RAW, 'viewer', 'admin')
    const body = await (await listGET()).json()
    const stems = body.entries.filter((e: { group: string }) => e.group === 'agent').map((e: { stem: string }) => e.stem)
    expect(stems).toContain(KEY_VIEWER)
    expect(stems).not.toContain('s-admin')
    expect([await (await read('agent', KEY_VIEWER)).status, (await read('agent', 's-admin')).status]).toEqual([200, 404])
    expect([(await download('agent', KEY_VIEWER)).status, (await download('agent', 's-admin')).status]).toEqual([200, 404])
    expect([(await zip({ ids: [`agent/${KEY_VIEWER}`] })).status, (await zip({ ids: ['agent/s-admin'] })).status]).toEqual([200, 404])
  })
})

describe('write sharing not in force (§9.2: own chats only)', () => {
  test("the shared chat leaves the list, its read and its zip; the reader's own stay", async () => {
    setFlagsForTests({ identity: true, permissions: true, sharing: true })
    const body = await (await listGET()).json()
    expect(body.entries.filter((e: { group: string }) => e.group === 'agent').map((e: { stem: string }) => e.stem).sort())
      .toEqual([KEY_VIEWER, KEY_HASHED, KEY_RUNNING].sort())
    expect((await read('agent', KEY_SHARED)).status).toBe(404)
    expect((await zip({ ids: [`agent/${KEY_SHARED}`] })).status).toBe(404)
    expect((await read('agent', KEY_VIEWER)).status).toBe(200)
  })
})
