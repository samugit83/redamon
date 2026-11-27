/**
 * The one agent predicate and the display joins (LOGS_MANAGEMENT §7.1, §7.2, §9.2). The real
 * readableConversationsWhere and the real switches decide, over an in-memory conversation table that
 * evaluates the where clause it builds; only the database and projectAccess (for "by") are doubles.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { conversation, conversationTable, type ConversationRow } from './__testing__/conversationTable'

const db = vi.hoisted(() => ({
  policy: { enabled: true, maxLevel: 'write' } as Record<string, unknown>,
  managersSeeAll: false,
  rows: [] as unknown[],
  triageRuns: [] as Array<Record<string, unknown>>,
  remediations: [] as Array<Record<string, unknown>>,
  users: [] as Array<{ id: string; name: string | null; email: string }>,
  access: {} as Record<string, unknown>,
}))
const table = conversationTable(() => db.rows as ConversationRow[])
const triageFindMany = vi.fn(async ({ where }: { where: { id: { in: string[] }; projectId: string } }) =>
  db.triageRuns.filter((r) => where.id.in.includes(r.id as string) && r.projectId === where.projectId))
const remediationFindMany = vi.fn(async ({ where }: { where: { id: { in: string[] }; projectId: string } }) =>
  db.remediations.filter((r) => where.id.in.includes(r.id as string) && r.projectId === where.projectId))
const userFindMany = vi.fn(async ({ where }: { where: { id: { in: string[] } } }) => db.users.filter((u) => where.id.in.includes(u.id)))
const projectAccessDouble = vi.fn(async ({ userId }: { userId: string }) => db.access[userId] ?? null)

vi.mock('@/lib/prisma', () => ({
  default: {
    instanceSettings: { findUnique: async () => ({ sharingPolicy: db.policy }) },
    projectAccessPolicy: { findUnique: async () => ({ managersSeeAllConversations: db.managersSeeAll }) },
    conversation: { findMany: (...a: [never]) => table.findMany(...a) },
    triageRun: { findMany: (...a: [never]) => triageFindMany(...a) },
    remediation: { findMany: (...a: [never]) => remediationFindMany(...a) },
    user: { findMany: (...a: [never]) => userFindMany(...a) },
  },
}))
vi.mock('@/lib/authz/projectAccess', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/projectAccess')>()),
  projectAccess: (...a: [never]) => projectAccessDouble(...a),
}))

import { setFlagsForTests, type RbacFlags } from '@/lib/authz/flags'
import { clearSharingPolicyCacheForTests } from '@/lib/authz/sharingPolicy'
import type { ProjectAccess } from '@/lib/authz/projectAccess'
import { routeKey } from './ids'
import { memberNames, presentEntries, readableAgentSession, readableAgentSessions, readableEntries, type LogReader } from './joins'
import type { OrchestratorLogEntry } from './orchestratorLogs'

const P = 'p1'
const project = { id: P, userId: 'owner' }
const ACCESS: Record<string, ProjectAccess> = {
  owner: { project, level: 'owner', toggles: { rawData: true }, via: 'owner' },
  coowner: { project, level: 'write', toggles: { rawData: true, runScans: false, useAgent: false, exploit: false, manage: true }, via: 'share' },
  readRaw: { project, level: 'read', toggles: { rawData: true }, via: 'share' },
  breakGlass: { project, level: 'read', toggles: { rawData: true }, via: 'break_glass' },
}
const reader = (who: keyof typeof ACCESS, viewerId: string): LogReader => ({ access: ACCESS[who], projectId: P, viewerId })
// readableConversationsWhere's answer for the viewer on a Read share with Raw data, write sharing in force.
const READABLE_BY_VIEWER = { OR: [{ projectId: P, userId: 'viewer' }, { projectId: P, share: { isNot: null } }] }

const ALL_ON: Partial<RbacFlags> = { identity: true, permissions: true, sharing: true, sharingWrite: true }
const LONG = 'x'.repeat(130)
const KEYS = {
  owner: 's-owner',
  shared: routeKey('chat.alice'),
  bob: 's-bob',
  viewer: 's-viewer',
  long: routeKey(LONG),
}
// Every stem a reader may ask about, the ones no readable conversation can map to included.
const ASKED = [...Object.values(KEYS), 'chat_alice', LONG, 's-elsewhere', routeKey('never.written')]

beforeEach(() => {
  db.policy = { enabled: true, maxLevel: 'write' }
  db.managersSeeAll = false
  db.rows = [
    conversation({ id: 'c-owner', userId: 'owner', sessionId: 's-owner', title: 'Owner chat' }),
    conversation({ id: 'c-shared', userId: 'alice', sessionId: 'chat.alice', shared: true }),
    conversation({ id: 'c-bob', userId: 'bob', sessionId: 's-bob' }),
    conversation({ id: 'c-viewer', userId: 'viewer', sessionId: 's-viewer', agentRunning: true }),
    conversation({ id: 'c-long', userId: 'viewer', sessionId: LONG }),
    conversation({ id: 'c-elsewhere', userId: 'viewer', sessionId: 's-elsewhere', projectId: 'p2' }),
  ]
  db.triageRuns = []
  db.remediations = []
  db.users = []
  db.access = {}
  for (const f of [table.findMany, triageFindMany, remediationFindMany, userFindMany, projectAccessDouble]) f.mockClear()
  clearSharingPolicyCacheForTests()
  setFlagsForTests(ALL_ON)
})
afterEach(() => setFlagsForTests(null))

const readable = async (r: LogReader) => [...(await readableAgentSessions(r, ASKED)).keys()].sort()

describe('the agent predicate, write sharing in force (§9.2)', () => {
  test('the author reads their own chats, and the shared ones; not another person\'s private chat', async () => {
    expect(await readable(reader('readRaw', 'viewer'))).toEqual([KEYS.long, KEYS.shared, KEYS.viewer].sort())
  })

  test('the owner without "managers see all": own and shared', async () => {
    expect(await readable(reader('owner', 'owner'))).toEqual([KEYS.owner, KEYS.shared].sort())
  })

  test('managers see all: the owner and a co-owner read every chat of the project, never another project\'s', async () => {
    db.managersSeeAll = true
    const all = [KEYS.owner, KEYS.shared, KEYS.bob, KEYS.viewer, KEYS.long].sort()
    expect(await readable(reader('owner', 'owner'))).toEqual(all)
    expect(await readable(reader('coowner', 'coowner'))).toEqual(all)
  })

  test('a Read share with Raw data never gets the managers view, even with it on', async () => {
    db.managersSeeAll = true
    expect(await readable(reader('readRaw', 'collab'))).toEqual([KEYS.shared])
  })

  test("Root's break-glass reads every chat of the project", async () => {
    expect(await readable(reader('breakGlass', 'root'))).toEqual([KEYS.owner, KEYS.shared, KEYS.bob, KEYS.viewer, KEYS.long].sort())
  })

  test('an admin acting as a collaborator holds the share at Read (projectAccess, D-22): the member\'s own and shared only', async () => {
    db.managersSeeAll = true
    db.rows = [...db.rows as ConversationRow[], conversation({ id: 'c-co', userId: 'coowner', sessionId: 's-co' })]
    const asked = [...ASKED, 's-co']
    // The co-owner in person reads every chat of the project under the owner's policy...
    expect((await readableAgentSessions(reader('coowner', 'coowner'), asked)).size).toBe(6)
    // ...an admin acting as them gets their share at Read with its Raw data (can() passes actingAs): theirs and shared.
    expect([...(await readableAgentSessions(reader('readRaw', 'coowner'), asked)).keys()].sort()).toEqual(['s-co', KEYS.shared].sort())
  })
})

describe('the agent predicate, write sharing not in force (§9.2: own only)', () => {
  test.each([
    ['sharing on, the write switch off', { identity: true, permissions: true, sharing: true }, { enabled: true, maxLevel: 'write' }],
    ["the write switch on, Root's policy at read", ALL_ON, { enabled: true, maxLevel: 'read' }],
    ['every switch off', {}, { enabled: true, maxLevel: 'write' }],
  ] as Array<[string, Partial<RbacFlags>, Record<string, unknown>]>)('%s: every reader gets their own chats only', async (_what, flags, policy) => {
    setFlagsForTests(flags)
    db.policy = policy
    db.managersSeeAll = true
    expect(await readable(reader('owner', 'owner'))).toEqual([KEYS.owner])
    expect(await readable(reader('readRaw', 'viewer'))).toEqual([KEYS.long, KEYS.viewer].sort())
    expect(await readable(reader('breakGlass', 'root'))).toEqual([])
  })
})

describe('stems map only through routeKey', () => {
  test('a hashed key is found by keying the readable chats; the lossy form and the raw id are not keys', async () => {
    const r = reader('readRaw', 'viewer')
    expect(await readableAgentSession(r, KEYS.shared)).toMatchObject({ conversationId: 'c-shared' })
    expect(await readableAgentSession(r, 'chat_alice')).toBeNull()
    // A safe-looking id longer than 120 characters is stored under its hash, never under itself.
    expect(await readableAgentSession(r, LONG)).toBeNull()
    expect(await readableAgentSession(r, KEYS.long)).toMatchObject({ conversationId: 'c-long' })
  })

  test('only plain keys asked: the query narrows to those session ids inside the predicate', async () => {
    expect(await readableAgentSession(reader('readRaw', 'viewer'), 's-viewer')).toEqual({
      conversationId: 'c-viewer', title: '', agentRunning: true, createdAt: new Date('2026-11-20T10:00:00Z'), author: 'viewer name',
    })
    // No hashed key asked: the readable chats' session ids are never listed.
    expect(table.findMany).toHaveBeenCalledTimes(1)
    const { where } = table.findMany.mock.calls[0][0] as { where: unknown }
    expect(where).toEqual({ AND: [READABLE_BY_VIEWER, { sessionId: { in: ['s-viewer'] } }] })
  })

  test('a hashed key among them: only the readable session ids are read and keyed, then the matches are looked up with the plain ones', async () => {
    const found = await readableAgentSessions(reader('readRaw', 'viewer'), ['s-viewer', KEYS.shared])
    expect([...found.keys()].sort()).toEqual(['s-viewer', KEYS.shared].sort())
    expect(table.findMany).toHaveBeenCalledTimes(2)
    const [scan, lookup] = table.findMany.mock.calls.map(([arg]) => arg as { where: unknown; select: Record<string, unknown> })
    expect(scan).toEqual({ where: READABLE_BY_VIEWER, select: { sessionId: true } })
    expect(lookup.where).toEqual({ AND: [READABLE_BY_VIEWER, { sessionId: { in: ['s-viewer', 'chat.alice'] } }] })
    expect(Object.keys(lookup.select)).toContain('title')
  })

  test('a hashed key no readable chat has: the session ids are read, nothing more', async () => {
    expect((await readableAgentSessions(reader('readRaw', 'viewer'), [routeKey('never.written')])).size).toBe(0)
    expect(table.findMany).toHaveBeenCalledTimes(1)
  })

  test('no agent stem asked reads nothing', async () => {
    expect((await readableAgentSessions(reader('owner', 'owner'), [])).size).toBe(0)
    expect(table.findMany).not.toHaveBeenCalled()
  })
})

const entry = (group: OrchestratorLogEntry['group'], stem: string, meta: Record<string, unknown> | null = null, more: Partial<OrchestratorLogEntry> = {}): OrchestratorLogEntry =>
  ({ id: `${group}/${stem}`, group, stem, bytes: 100, inUse: false, compressed: false, detail: 'none', meta, ...more })

describe("a chat reassigned from a deleted account (T24)", () => {
  const reassigned = () => {
    db.rows = [
      ...db.rows as ConversationRow[],
      conversation({ id: 'c-gone', userId: 'owner', sessionId: 's-gone', formerAuthorId: 'gone', formerAuthorLabel: 'Gone Person' }),
      conversation({ id: 'c-gone-nolabel', userId: 'owner', sessionId: 's-gone-2', formerAuthorId: 'gone2', formerAuthorLabel: null }),
    ]
  }

  test('with the write switch on, "by" is the deleted account as the conversation list names it', async () => {
    reassigned()
    const found = await readableAgentSessions(reader('owner', 'owner'), ['s-gone', 's-gone-2', 's-owner'])
    expect([found.get('s-gone')?.author, found.get('s-gone-2')?.author, found.get('s-owner')?.author])
      .toEqual(['Gone Person (account deleted)', null, 'owner name'])
    expect(Object.keys(table.findMany.mock.calls[0][0].select ?? {})).toEqual(expect.arrayContaining(['formerAuthorId', 'formerAuthorLabel']))
  })

  test('with the write switch off the reassignment columns are not read: the chat is its present author\'s', async () => {
    setFlagsForTests({ identity: true, permissions: true, sharing: true })
    reassigned()
    const found = await readableAgentSessions(reader('owner', 'owner'), ['s-gone'])
    expect(found.get('s-gone')?.author).toBe('owner name')
    const keys = Object.keys(table.findMany.mock.calls[0][0].select ?? {})
    expect(keys).not.toContain('formerAuthorId')
    expect(keys).not.toContain('formerAuthorLabel')
  })
})

describe('readableEntries', () => {
  test('every scan, triage and CodeFix entry; the agent entries the predicate opens', async () => {
    const listed = [entry('recon', 'r1'), entry('agent', KEYS.bob), entry('agent', KEYS.viewer), entry('triage', 't1'), entry('codefix', 'cf1')]
    const { entries, sessions } = await readableEntries(reader('readRaw', 'viewer'), listed)
    expect(entries.map((e) => e.id)).toEqual(['recon/r1', `agent/${KEYS.viewer}`, 'triage/t1', 'codefix/cf1'])
    expect([...sessions.keys()]).toEqual([KEYS.viewer])
  })
})

describe('"by": owner or collaborator only (§7.2)', () => {
  test('a share and the owner are named; oversight, break-glass and a stranger are not; a malformed id is never asked', async () => {
    db.access = {
      owner: { via: 'owner' }, collab: { via: 'share' }, admin: { via: 'oversight' }, glass: { via: 'break_glass' },
    }
    db.users = [
      { id: 'owner', name: 'Olivia', email: 'o@example.test' },
      { id: 'collab', name: ' ', email: 'c@example.test' },
      { id: 'admin', name: 'Admin', email: 'a@example.test' },
    ]
    const names = await memberNames(reader('owner', 'owner'), ['owner', 'collab', 'admin', 'glass', 'stranger', 'owner', 'bad id!'])
    expect(Object.fromEntries(names)).toEqual({ owner: 'Olivia', collab: 'c@example.test' })
    expect(projectAccessDouble.mock.calls.map(([s]) => s.userId).sort()).toEqual(['admin', 'collab', 'glass', 'owner', 'stranger'])
    expect(projectAccessDouble.mock.calls.every((c) => (c as unknown[])[1] === P)).toBe(true)
    expect(userFindMany.mock.calls[0][0].where.id.in.sort()).toEqual(['collab', 'owner'])
  })

  test('at most five membership checks run at once', async () => {
    let inFlight = 0
    let most = 0
    projectAccessDouble.mockImplementation(async () => {
      inFlight += 1
      most = Math.max(most, inFlight)
      await new Promise((resolve) => setTimeout(resolve, 1))
      inFlight -= 1
      return null
    })
    try {
      await memberNames(reader('owner', 'owner'), Array.from({ length: 12 }, (_, i) => `u${i}`))
      expect(projectAccessDouble).toHaveBeenCalledTimes(12)
      expect(most).toBe(5)
    } finally {
      projectAccessDouble.mockImplementation(async ({ userId }: { userId: string }) => db.access[userId] ?? null)
    }
  })

  test('at most 50 people are asked, however many a meta names', async () => {
    await memberNames(reader('owner', 'owner'), Array.from({ length: 80 }, (_, i) => `u${i}`))
    expect(projectAccessDouble).toHaveBeenCalledTimes(50)
    expect(userFindMany).not.toHaveBeenCalled()
  })
})

describe('presentEntries (§7.2)', () => {
  test('scan metas, the triage run and remediation of this project, the chat, and "by" for members only', async () => {
    db.access = { owner: { via: 'owner' }, collab: { via: 'share' } }
    db.users = [{ id: 'owner', name: 'Olivia', email: 'o@example.test' }, { id: 'collab', name: 'Carl', email: 'c@example.test' }, { id: 'stranger', name: 'Eve', email: 'e@example.test' }]
    db.triageRuns = [
      { id: 'tr1', projectId: P, status: 'completed_partial', startedAt: new Date('2026-11-21T08:00:00Z'), finishedAt: new Date('2026-11-21T08:05:00Z'), actorUserId: 'collab' },
      { id: 'tr-other', projectId: 'p2', status: 'failed', startedAt: new Date('2026-11-21T09:00:00Z'), finishedAt: null, actorUserId: 'owner' },
    ]
    db.remediations = [{ id: 'rem1', projectId: P, title: 'Fix the header' }, { id: 'rem-other', projectId: 'p2', title: 'Elsewhere' }]
    const listed = [
      entry('recon', '20261122T100000Z_r1', {
        status: 'completed', level: 'verbose', started_at: '2026-11-22T10:00:00Z', finished_at: '2026-11-22T10:42:00Z',
        lines: 1873, truncated: true, exit_code: 0, kind: 'recon', run_id: 'r1', actor_user_id: 'owner',
      }, { detail: 'redacted', compressed: true }),
      entry('partial_recon', '20261122T090000Z_nuclei_r2', { status: 'weird', started_at: 'not a date', actor_user_id: 'stranger', lines: 'many' }),
      entry('gvm', '20261122T080000Z_l1', { status: 'running', started_at: '2026-11-22T08:00:00Z', actor_user_id: 'collab' }, { inUse: true }),
      entry('triage', '20261121T080000Z_t1', { status: 'running', triage_run_id: 'tr1', started_at: '2026-11-21T07:59:59Z' }),
      entry('triage', '20261121T090000Z_t2', { status: 'failed', triage_run_id: 'tr-other', started_at: '2026-11-21T09:00:00Z' }),
      entry('codefix', '20261120T080000Z_cf1', { remediation_id: 'rem1', started_at: '2026-11-20T08:00:00Z' }),
      entry('codefix', '20261120T070000Z_cf2', { remediation_id: 'rem-other', started_at: '2026-11-20T07:00:00Z' }),
      entry('agent', KEYS.viewer, { session_id: 'someone-else', started_at: '2026-11-19T08:00:00Z' }),
    ]
    const r = reader('readRaw', 'viewer')
    const out = await presentEntries(r, await readableEntries(r, listed))
    expect(out.map((e) => e.id)).toEqual([
      'recon/20261122T100000Z_r1', 'gvm/20261122T080000Z_l1', 'triage/20261121T090000Z_t2', 'triage/20261121T080000Z_t1',
      'codefix/20261120T080000Z_cf1', 'codefix/20261120T070000Z_cf2', `agent/${KEYS.viewer}`, 'partial_recon/20261122T090000Z_nuclei_r2',
    ])
    const by = Object.fromEntries(out.map((e) => [e.id, e]))
    expect(by['recon/20261122T100000Z_r1']).toEqual({
      id: 'recon/20261122T100000Z_r1', group: 'recon', stem: '20261122T100000Z_r1', bytes: 100, inUse: false, compressed: true,
      detail: 'redacted', status: 'completed', level: 'verbose', startedAt: '2026-11-22T10:00:00Z', finishedAt: '2026-11-22T10:42:00Z',
      lines: 1873, truncated: true, exitCode: 0, kind: 'recon', runId: 'r1', by: 'Olivia', title: null,
      conversationId: null, triageRunId: null, remediationId: null,
    })
    // A name a host-edited meta names is shown only for a member; values outside their type read as unknown.
    expect(by['partial_recon/20261122T090000Z_nuclei_r2']).toMatchObject({ by: null, status: null, startedAt: null, lines: null })
    expect(by['gvm/20261122T080000Z_l1']).toMatchObject({ by: 'Carl', status: 'running', inUse: true })
    expect(by['triage/20261121T080000Z_t1']).toMatchObject({
      triageRunId: 'tr1', status: 'completed', startedAt: '2026-11-21T08:00:00.000Z', finishedAt: '2026-11-21T08:05:00.000Z', by: 'Carl',
    })
    // Another project's run or remediation named in a meta is not joined.
    expect(by['triage/20261121T090000Z_t2']).toMatchObject({ triageRunId: null, status: 'failed', by: null })
    expect(by['codefix/20261120T080000Z_cf1']).toMatchObject({ remediationId: 'rem1', title: 'Fix the header' })
    expect(by['codefix/20261120T070000Z_cf2']).toMatchObject({ remediationId: null, title: null })
    expect(by[`agent/${KEYS.viewer}`]).toMatchObject({
      conversationId: 'c-viewer', inUse: true, status: 'running', by: 'viewer name', startedAt: '2026-11-19T08:00:00Z',
    })
    expect(triageFindMany.mock.calls[0][0].where).toEqual({ id: { in: ['tr1', 'tr-other'] }, projectId: P })
    expect(remediationFindMany.mock.calls[0][0].where).toEqual({ id: { in: ['rem1', 'rem-other'] }, projectId: P })
    // "by" asked projectAccess about each actor once, on this project.
    expect(projectAccessDouble.mock.calls.map(([s]) => s.userId).sort()).toEqual(['collab', 'owner', 'stranger'])
  })

  test('nothing to join reads nothing', async () => {
    const r = reader('owner', 'owner')
    expect(await presentEntries(r, { entries: [entry('recon', 'r1')], sessions: new Map() })).toHaveLength(1)
    expect(triageFindMany).not.toHaveBeenCalled()
    expect(remediationFindMany).not.toHaveBeenCalled()
    expect(userFindMany).not.toHaveBeenCalled()
  })
})
