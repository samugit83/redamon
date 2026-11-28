/**
 * The project's source code routes (Project Settings > Source Code): PUT/DELETE /source-code,
 * POST /source-code/refresh, GET/POST /source-code/brief.
 *
 * Each asks project:source_code (W+A) first; a workspace folder also needs workspace:read and GitHub
 * workspace:import (requireAlso); a collaborator's attach, refresh or rebuild records a `code_brief`
 * spend before anything is written; the person's own GitHub token goes to the agent call only, and
 * never under act-as; every change commits with its audit row; the brief reads at R*; the switch off
 * answers 404 before anything is read. The permission guard is a double that honours requireAlso and
 * requireLevel against the permissions and level set per test (its own tests live in lib/authz).
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const TOKEN = 'ghp_' + 'z'.repeat(36)

const h = vi.hoisted(() => ({
  held: new Set<string>(),
  level: 'owner' as string,
  actingAs: false,
  person: 'alice',
  spendRefused: false,
  spends: [] as string[],
  token: '' as string,
  source: null as null | Record<string, unknown>,
  snaps: [] as Array<Record<string, unknown>>,
  audit: [] as Array<Record<string, unknown>>,
  agent: [] as Array<{ method: string; path: string; body: Record<string, unknown> | null }>,
  agentStatus: 202,
  agentBody: {} as Record<string, unknown>,
  reads: 0,
}))

const LEVELS = ['R', 'R*', 'W', 'W+A', 'M', 'owner']
vi.mock('@/lib/authz/guards', () => ({
  requirePermission: vi.fn(async (_req: unknown, permission: string) => (h.held.has(permission)
    ? { permission, actingAs: h.actingAs ? { id: 'admin' } : null, effective: { userId: h.person }, session: { userId: h.person },
        access: { level: h.level, project: { id: 'P1', userId: 'alice' } } }
    : NextResponse.json({ code: 'forbidden', permission }, { status: 403 }))),
  requireAlso: vi.fn((_auth: unknown, permission: string) => (h.held.has(permission)
    ? null : NextResponse.json({ code: 'forbidden', permission }, { status: 403 }))),
  requireLevel: vi.fn((_auth: unknown, level: string) => (LEVELS.indexOf(h.level) >= LEVELS.indexOf(level)
    ? null : NextResponse.json({ code: 'forbidden_level', level }, { status: 403 }))),
}))
vi.mock('@/lib/authz/ownerSpend', () => ({
  recordFeatureSpend: vi.fn(async (_auth: unknown, feature: string) => {
    if (h.spendRefused) return NextResponse.json({ code: 'owner_credentials_refused' }, { status: 403 })
    h.spends.push(feature)
    return null
  }),
}))
vi.mock('@/lib/authz/actAsRefusals', () => ({
  refuseWhileActingAs: vi.fn(async (_ctx: unknown, action: string) => (h.actingAs
    ? NextResponse.json({ code: 'not_while_acting_as', action }, { status: 403 }) : null)),
}))
vi.mock('@/lib/workspaceImport/githubToken', () => ({ githubTokenForImport: vi.fn(async () => h.token) }))
vi.mock('@/lib/auditActor', () => ({ auditActorOf: () => ({ actorId: h.person }), sessionActor: () => ({}) }))
vi.mock('@/lib/audit', () => ({ writeAuditTx: async (_tx: unknown, row: Record<string, unknown>) => { h.audit.push(row) } }))
vi.mock('@/lib/auditForward', () => ({ auditedTransaction: async (p: unknown, fn: (tx: unknown) => unknown) => fn(p) }))
vi.mock('@/lib/agentFetch', () => ({
  agentFetch: vi.fn(async (path: string, init: RequestInit) => {
    h.agent.push({ method: init.method ?? 'GET', path, body: init.body ? JSON.parse(String(init.body)) : null })
    return new Response(JSON.stringify(h.agentBody), { status: h.agentStatus })
  }),
}))
vi.mock('@/lib/prisma', () => {
  const find = (id: string) => h.snaps.find((s) => s.id === id) ?? null
  const prisma = {
    project: { findUnique: async () => ({ agentOpenaiModel: 'deepseek/deepseek-v4-pro' }) },
    projectCodeSource: {
      findUnique: async () => { h.reads += 1; return h.source },
      upsert: async ({ create, update }: { create: Record<string, unknown>; update: Record<string, unknown> }) => {
        h.source = h.source ? { ...h.source, ...update } : { ...create, currentSnapshotId: null }
      },
      update: async ({ data }: { data: Record<string, unknown> }) => { h.source = { ...h.source!, ...data } },
      delete: async () => { h.source = null },
    },
    codeSnapshot: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: `snapnew${h.snaps.length + 1}`, ...data }
        h.snaps.push(row)
        return row
      },
      // A copy, as Prisma returns: a route that remembers a row's old value must not see later writes.
      findUnique: async ({ where }: { where: { id: string } }) => { const r = find(where.id); return r ? { ...r } : null },
      findMany: async () => [...h.snaps],
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => { Object.assign(find(where.id)!, data) },
      updateMany: async () => ({ count: 0 }),
      deleteMany: async () => { h.snaps = [] },
      delete: async ({ where }: { where: { id: string } }) => { h.snaps = h.snaps.filter((s) => s.id !== where.id) },
    },
    agentSessionMode: { groupBy: async () => [] },
  }
  return { default: prisma }
})

import { DELETE, PUT } from './route'
import { POST as REFRESH } from './refresh/route'
import { GET as BRIEF_GET, POST as BRIEF_POST } from './brief/route'

const params = { params: Promise.resolve({ id: 'P1' }) }
const req = (method: string, path = '', body?: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(`http://localhost/api/projects/P1/source-code${path}`, {
    method, headers: { 'Content-Type': 'application/json', ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
const attach = (body: unknown, headers: Record<string, string> = {}) => PUT(req('PUT', '', body, headers), params)
const ALL = ['project:source_code', 'workspace:read', 'workspace:import', 'recon:read']

beforeEach(() => {
  h.held = new Set(ALL)
  h.level = 'owner'
  h.actingAs = false
  h.person = 'alice'
  h.spendRefused = false
  h.spends = []
  h.token = ''
  h.source = null
  h.snaps = []
  h.audit = []
  h.agent = []
  h.agentStatus = 202
  h.agentBody = { started: true }
  h.reads = 0
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe('PUT /source-code (attach)', () => {
  test('a workspace folder: source row, pending snapshot, audit naming the model, then the agent job', async () => {
    const res = await attach({ kind: 'workspace', path: '/app-src/', excludes: ['tests/**'] })
    expect(res.status).toBe(202)
    expect(await res.json()).toMatchObject({ snapshotId: 'snapnew1', replaced: false, tokenUsed: false })
    expect(h.source).toMatchObject({ kind: 'workspace', sourceRef: { path: 'app-src' }, excludes: ['tests/**'], updatedById: 'alice' })
    expect(h.snaps[0]).toMatchObject({ status: 'pending', createdById: 'alice', kind: 'workspace' })
    expect(h.audit).toEqual([expect.objectContaining({ action: 'source_code.attach', projectId: 'P1',
      after: expect.objectContaining({ kind: 'workspace', model: 'deepseek/deepseek-v4-pro' }) })])
    expect(h.agent).toEqual([expect.objectContaining({ method: 'POST', path: '/code-intel/snapshots' })])
    expect(h.agent[0].body).toMatchObject({ projectId: 'P1', snapshotId: 'snapnew1', source: { kind: 'workspace', path: 'app-src' }, avoid: ['tests/**'] })
    expect(h.agent[0].body).not.toHaveProperty('githubToken')
    expect(h.spends).toEqual(['code_brief'])
  })

  test('without project:source_code nothing is written or sent', async () => {
    h.held.delete('project:source_code')
    const res = await attach({ kind: 'workspace', path: 'app-src' })
    expect(res.status).toBe(403)
    expect([h.source, h.snaps.length, h.audit.length, h.agent.length, h.spends.length]).toEqual([null, 0, 0, 0, 0])
  })

  test('the second permission follows the kind: workspace:read for a folder, workspace:import for GitHub', async () => {
    h.held.delete('workspace:read')
    let res = await attach({ kind: 'workspace', path: 'app-src' })
    expect(res.status).toBe(403)
    expect((await res.json()).permission).toBe('workspace:read')
    res = await attach({ kind: 'github', owner: 'acme/shop' })
    expect(res.status).toBe(202)
    h.held = new Set(ALL)
    h.held.delete('workspace:import')
    h.audit = []
    h.agent = []
    res = await attach({ kind: 'github', owner: 'acme/shop' })
    expect(res.status).toBe(403)
    expect((await res.json()).permission).toBe('workspace:import')
    expect(h.audit).toEqual([])
    expect(h.agent).toEqual([])
  })

  test("the person's own GitHub token reaches the agent call only, never a row or the audit", async () => {
    h.token = TOKEN
    const res = await attach({ kind: 'github', owner: 'acme', repo: 'shop', ref: 'v1.2', subpath: 'api' })
    expect(res.status).toBe(202)
    expect((await res.json()).tokenUsed).toBe(true)
    expect(h.agent[0].body).toMatchObject({ githubToken: TOKEN, source: { kind: 'github', owner: 'acme', repo: 'shop', ref: 'v1.2', subpath: 'api' } })
    const stored = JSON.stringify({ source: h.source, snaps: h.snaps, audit: h.audit })
    expect(stored).not.toContain(TOKEN)
  })

  test('act-as is Read only: no attach, refresh, rebuild or remove, and no token sent (review 2026-11-28)', async () => {
    h.token = TOKEN
    h.actingAs = true
    h.source = { projectId: 'P1', kind: 'github', sourceRef: { owner: 'acme', repo: 'shop', ref: '', subpath: '' }, excludes: [],
                 currentSnapshotId: 'snapA', label: 'acme/shop' }
    h.snaps = [{ id: 'snapA', projectId: 'P1', status: 'ready', briefStatus: 'ready', label: 'x' }]
    for (const res of [await attach({ kind: 'github', owner: 'acme/shop' }), await REFRESH(req('POST', '/refresh'), params),
                       await BRIEF_POST(req('POST', '/brief'), params), await DELETE(req('DELETE'), params)]) {
      expect(res.status).toBe(403)
      expect(await res.json()).toMatchObject({ code: 'not_while_acting_as', action: 'use_source_code' })
    }
    expect([h.agent.length, h.audit.length, h.spends.length, h.snaps.length]).toEqual([0, 0, 0, 1])
    expect(h.source).not.toBeNull()
  })

  test('a refused owner spend stops the attach before any write', async () => {
    h.spendRefused = true
    const res = await attach({ kind: 'workspace', path: 'app-src' })
    expect(res.status).toBe(403)
    expect([h.source, h.snaps.length, h.audit.length, h.agent.length]).toEqual([null, 0, 0, 0])
  })

  test('a malformed source and a cross-origin request write nothing', async () => {
    for (const body of [{ kind: 'workspace', path: '../other' }, { kind: 'github', repo: 'not a repo' }, { kind: 'ftp' }]) {
      const res = await attach(body)
      expect(res.status).toBe(400)
    }
    const res = await attach({ kind: 'workspace', path: 'app-src' }, { Origin: 'http://evil.invalid' })
    expect(res.status).toBe(403)
    expect([h.source, h.audit.length, h.agent.length]).toEqual([null, 0, 0])
  })

  test('an unreachable agent marks the snapshot failed and answers 503', async () => {
    const { agentFetch } = await import('@/lib/agentFetch')
    vi.mocked(agentFetch).mockRejectedValueOnce(new Error('ECONNREFUSED'))
    const res = await attach({ kind: 'workspace', path: 'app-src' })
    expect(res.status).toBe(503)
    expect(h.snaps[0]).toMatchObject({ status: 'failed' })
  })

  test('the switch off answers 404 before anything is read', async () => {
    vi.stubEnv('WHITE_BOX_ENABLED', 'false')
    const res = await attach({ kind: 'workspace', path: 'app-src' })
    expect(res.status).toBe(404)
    expect((await res.json()).code).toBe('white_box_disabled')
    expect([h.reads, h.agent.length, h.audit.length]).toEqual([0, 0, 0])
  })
})

describe('DELETE /source-code (remove)', () => {
  test('removes the source and every snapshot, audited, then the files on the agent', async () => {
    h.source = { projectId: 'P1', kind: 'workspace', label: 'workspace:app-src', currentSnapshotId: 'snapA' }
    h.snaps = [{ id: 'snapA', projectId: 'P1', status: 'ready' }]
    const res = await DELETE(req('DELETE'), params)
    expect(await res.json()).toEqual({ removed: true })
    expect([h.source, h.snaps.length]).toEqual([null, 0])
    expect(h.audit).toEqual([expect.objectContaining({ action: 'source_code.remove', before: { kind: 'workspace', label: 'workspace:app-src' } })])
    expect(h.agent).toEqual([expect.objectContaining({ method: 'DELETE', path: '/code-intel/projects/P1' })])
  })

  test('nothing attached: no audit row, no agent call; refused without the permission', async () => {
    let res = await DELETE(req('DELETE'), params)
    expect(await res.json()).toEqual({ removed: false })
    expect([h.audit.length, h.agent.length]).toEqual([0, 0])
    h.held.delete('project:source_code')
    res = await DELETE(req('DELETE'), params)
    expect(res.status).toBe(403)
  })
})

describe('POST /source-code/refresh', () => {
  test('no source attached is a 404; the stored kind decides the second permission', async () => {
    let res = await REFRESH(req('POST', '/refresh'), params)
    expect(res.status).toBe(404)
    h.source = { projectId: 'P1', kind: 'github', sourceRef: { owner: 'acme', repo: 'shop', ref: '', subpath: '' }, excludes: [] }
    h.held.delete('workspace:import')
    res = await REFRESH(req('POST', '/refresh'), params)
    expect(res.status).toBe(403)
    expect([h.audit.length, h.agent.length, h.spends.length]).toEqual([0, 0, 0])
  })

  test('takes a new snapshot of the same source with the refresher\'s own token, audited', async () => {
    h.person = 'carol'
    h.token = TOKEN
    h.source = { projectId: 'P1', kind: 'github', sourceRef: { owner: 'acme', repo: 'shop', ref: 'main', subpath: '' }, excludes: ['docs/**'] }
    const res = await REFRESH(req('POST', '/refresh'), params)
    expect(res.status).toBe(202)
    expect(h.spends).toEqual(['code_brief'])
    expect(h.audit).toEqual([expect.objectContaining({ action: 'source_code.refresh' })])
    expect(h.agent[0].body).toMatchObject({ githubToken: TOKEN, avoid: ['docs/**'], actorId: 'carol' })
    expect(h.snaps[0]).toMatchObject({ createdById: 'carol' })
  })
})

describe('/source-code/brief', () => {
  test('GET needs Raw data & files (R*): the brief is written from the code', async () => {
    h.source = { currentSnapshotId: 'snapA' }
    h.snaps = [{ id: 'snapA', projectId: 'P1', status: 'ready', label: 'x', commitSha: '', briefStatus: 'ready', briefModel: 'm' }]
    h.level = 'R'
    let res = await BRIEF_GET(req('GET', '/brief'), params)
    expect(res.status).toBe(403)
    expect(h.agent).toEqual([])
    h.level = 'R*'
    h.agentStatus = 200
    h.agentBody = { markdown: '# brief', brief: {}, index: { routes: [] } }
    res = await BRIEF_GET(req('GET', '/brief'), params)
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ snapshotId: 'snapA', markdown: '# brief' })
    expect(h.agent[0].path).toBe('/code-intel/snapshots/snapA/brief?projectId=P1')
  })

  test("GET never reads another project's snapshot by id", async () => {
    h.snaps = [{ id: 'snapX', projectId: 'P-other', status: 'ready' }]
    const res = await BRIEF_GET(req('GET', '/brief?snapshotId=snapX'), params)
    expect(res.status).toBe(404)
    expect(h.agent).toEqual([])
  })

  test('POST rebuilds only a ready snapshot, spends, audits, and restores the status when the agent refuses', async () => {
    h.source = { currentSnapshotId: 'snapA' }
    h.snaps = [{ id: 'snapA', projectId: 'P1', status: 'indexing', briefStatus: 'none', label: 'x' }]
    let res = await BRIEF_POST(req('POST', '/brief'), params)
    expect(res.status).toBe(409)
    h.snaps[0].status = 'ready'
    h.snaps[0].briefStatus = 'failed'
    h.agentStatus = 500
    res = await BRIEF_POST(req('POST', '/brief'), params)
    expect(res.status).toBe(502)
    expect(h.snaps[0].briefStatus).toBe('failed')
    expect(h.audit).toEqual([expect.objectContaining({ action: 'source_code.brief_rebuild' })])
    h.agentStatus = 202
    res = await BRIEF_POST(req('POST', '/brief'), params)
    expect(res.status).toBe(202)
    expect(h.snaps[0].briefStatus).toBe('building')
    expect(h.spends).toEqual(['code_brief', 'code_brief'])
  })
})
