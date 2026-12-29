/**
 * One CodeFix session per fix item (CypherFix bug 5).
 *
 * Two sessions on one item shared its worktree and force-pushed one branch, and either one's
 * teardown reset the item to pending whoever held it. The claim route takes the item for one
 * session at a time, lets a claim the agent stopped refreshing go after two minutes, and applies a
 * release only from the session that holds the item. Prisma is an in-memory table that evaluates
 * the route's `where` the way Postgres does, row by row, so a read-then-write route would let two
 * claims through where the conditional update lets one. The heartbeat and the release are the
 * running agent's alone (internal key); a browser may only claim, and the permission it asks is
 * proved with the real guard in ../../remediations.permissions.test.ts.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

type Row = Record<string, unknown>

const h = vi.hoisted(() => ({
  rows: new Map<string, Record<string, unknown>>(),
  internal: true,
  guard: vi.fn(),
  eff: vi.fn(),
  writes: 0,
}))

function matches(row: Row, where: Row): boolean {
  return Object.entries(where).every(([key, cond]) => {
    if (key === 'OR') return (cond as Row[]).some((w) => matches(row, w))
    const value = row[key]
    if (cond === null) return value === null
    if (cond instanceof Date) return value instanceof Date && value.getTime() === cond.getTime()
    if (typeof cond === 'object') {
      const c = cond as Row
      if ('not' in c) return value !== c.not
      if ('lt' in c) return value instanceof Date && value < (c.lt as Date)
      throw new Error(`the double does not evaluate this condition on ${key}`)
    }
    return value === cond
  })
}

vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
vi.mock('@/lib/prisma', () => ({
  default: {
    remediation: {
      findUnique: async ({ where, select }: { where: { id: string }; select?: Record<string, true> }) => {
        const row = h.rows.get(where.id)
        if (!row) return null
        return select ? Object.fromEntries(Object.keys(select).map((k) => [k, row[k]])) : { ...row }
      },
      // One row at a time with no await between the match and the write, as a row lock makes it.
      updateMany: async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0
        for (const row of h.rows.values()) {
          if (matches(row, where)) {
            Object.assign(row, data)
            count += 1
          }
        }
        h.writes += count
        return { count }
      },
    },
  },
}))
vi.mock('@/lib/session', () => ({ isInternalRequest: () => h.internal }))
vi.mock('@/lib/access', () => ({ requireEffectiveUser: () => h.eff() }))
vi.mock('@/lib/authz/guards', () => ({ requirePermission: (...a: unknown[]) => h.guard(...a) }))

import { INSTALLING, coreOperationRefusal } from '@/lib/corePlugins/__testing__/maintenance'
import { POST, PATCH, DELETE, CLAIM_STALE_MS } from './route'

const PROJECT = 'proj-1'
const MINUTE = 60_000

function call(method: 'POST' | 'PATCH' | 'DELETE', body: unknown) {
  const request = new NextRequest('http://x/api/remediations/rem-1/codefix-claim', {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { POST, PATCH, DELETE }[method](request, { params: Promise.resolve({ id: 'rem-1' }) })
}

const claim = (sessionId: string, extra: Row = {}) => call('POST', { sessionId, projectId: PROJECT, ...extra })
const beat = (sessionId: string) => call('PATCH', { sessionId, projectId: PROJECT })
const release = (sessionId: string, ending: Row = {}) => call('DELETE', { sessionId, projectId: PROJECT, ...ending })

function item(fields: Row = {}): Row {
  const row = {
    id: 'rem-1', projectId: PROJECT, status: 'pending', agentSessionId: '', agentHeartbeatAt: null,
    agentNotes: 'notes of the last run', fileChanges: [], prUrl: '', prStatus: 'none', fixBranch: '',
    ...fields,
  }
  h.rows.set('rem-1', row)
  return row
}

const row = () => h.rows.get('rem-1')!
const ago = (ms: number) => new Date(Date.now() - ms)

beforeEach(() => {
  vi.clearAllMocks()
  h.rows.clear()
  h.internal = true
  h.writes = 0
})

describe('claiming an item', () => {
  test('refused while a Core plugin is installed; a run under way keeps its item and ends', async () => {
    item()
    vi.mocked(coreOperationRefusal).mockResolvedValue(INSTALLING)
    const refused = await claim('codefix-A')
    expect([refused.status, (await refused.json()).code]).toEqual([409, 'core_plugin_operation'])
    expect(h.writes).toBe(0)
    vi.mocked(coreOperationRefusal).mockResolvedValue(null)
    expect((await claim('codefix-A')).status).toBe(200)
  })

  test('two claims: the first takes the item, the second gets 409 naming the holder', async () => {
    item()
    const first = await claim('codefix-A')
    expect(first.status).toBe(200)
    expect(row()).toMatchObject({ status: 'in_progress', agentSessionId: 'codefix-A', agentNotes: '' })
    expect(row().agentHeartbeatAt).toBeInstanceOf(Date)

    const second = await claim('codefix-B')
    expect(second.status).toBe(409)
    expect(await second.json()).toMatchObject({ code: 'codefix_claimed', holder: 'codefix-A' })
    expect(row().agentSessionId).toBe('codefix-A')
  })

  test('two claims at the same moment: exactly one wins', async () => {
    item()
    const answers = await Promise.all([claim('codefix-A'), claim('codefix-B')])
    expect(answers.map((r) => r.status).sort()).toEqual([200, 409])
    const winner = answers[0].status === 200 ? 'codefix-A' : 'codefix-B'
    expect(row().agentSessionId).toBe(winner)
  })

  test('a claim whose heartbeat is stale is taken', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-crashed', agentHeartbeatAt: ago(CLAIM_STALE_MS + MINUTE) })
    const res = await claim('codefix-B')
    expect(res.status).toBe(200)
    expect(row().agentSessionId).toBe('codefix-B')
    expect((row().agentHeartbeatAt as Date).getTime()).toBeGreaterThan(Date.now() - 5_000)
  })

  test('a claim still inside the window is not taken', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(CLAIM_STALE_MS - MINUTE) })
    const res = await claim('codefix-B')
    expect(res.status).toBe(409)
    expect(row().agentSessionId).toBe('codefix-A')
  })

  test('an item left in progress with no heartbeat (before claims, or a plain PUT) is taken', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-old' })
    expect((await claim('codefix-B')).status).toBe(200)
    expect(row().agentSessionId).toBe('codefix-B')
  })

  test('the claim window is two minutes', () => {
    expect(CLAIM_STALE_MS).toBe(2 * MINUTE)
  })
})

describe('the heartbeat', () => {
  test('the holder refreshes its claim', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    const res = await beat('codefix-A')
    expect(res.status).toBe(200)
    expect((row().agentHeartbeatAt as Date).getTime()).toBeGreaterThan(Date.now() - 5_000)
  })

  test('a session whose claim was taken over hears so, and the new holder keeps its claim', async () => {
    const at = ago(MINUTE)
    item({ status: 'in_progress', agentSessionId: 'codefix-B', agentHeartbeatAt: at })
    const res = await beat('codefix-A')
    expect(res.status).toBe(409)
    expect(await res.json()).toMatchObject({ code: 'codefix_claim_lost', holder: 'codefix-B' })
    expect(row()).toMatchObject({ agentSessionId: 'codefix-B', agentHeartbeatAt: at })
  })

  test('a heartbeat after the run ended does not bring the claim back', async () => {
    item({ status: 'pr_created', agentSessionId: 'codefix-A', agentHeartbeatAt: null })
    expect((await beat('codefix-A')).status).toBe(409)
    expect(row().agentHeartbeatAt).toBeNull()
  })
})

describe('releasing an item', () => {
  test('the holder writes its ending, the item is free and can be claimed again', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    const blocks = [{ block_id: 'b1', file_path: 'app.py', status: 'accepted' }]
    const res = await release('codefix-A', { status: 'pending', agentNotes: 'Nothing was pushed', fileChanges: blocks })
    expect(res.status).toBe(200)
    expect(row()).toMatchObject({
      status: 'pending', agentSessionId: '', agentHeartbeatAt: null, agentNotes: 'Nothing was pushed', fileChanges: blocks,
    })
    expect((await claim('codefix-B')).status).toBe(200)
  })

  test('a PR ending keeps the session that opened it named on the item', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    await release('codefix-A', {
      status: 'pr_created', prUrl: 'https://example.test/pull/1', prStatus: 'open', fixBranch: 'cypherfix/rem-1',
    })
    expect(row()).toMatchObject({
      status: 'pr_created', agentSessionId: 'codefix-A', agentHeartbeatAt: null,
      prUrl: 'https://example.test/pull/1', prStatus: 'open', fixBranch: 'cypherfix/rem-1',
    })
  })

  test('a release with no status gives the item back as pending', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    expect((await release('codefix-A')).status).toBe(200)
    expect(row()).toMatchObject({ status: 'pending', agentSessionId: '' })
  })

  test('a release by a session that does not hold the item changes nothing', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-B', agentHeartbeatAt: ago(MINUTE) })
    const before = structuredClone(row())
    const res = await release('codefix-A', { status: 'pending', agentNotes: 'stopped' })
    expect(res.status).toBe(409)
    expect(await res.json()).toMatchObject({ code: 'codefix_claim_not_held', holder: 'codefix-B' })
    expect(row()).toEqual(before)
    expect(h.writes).toBe(0)
  })

  test("a stopped session's release after its PR does not reset the item", async () => {
    item({ status: 'pr_created', agentSessionId: 'codefix-A', prUrl: 'https://example.test/pull/1' })
    const before = structuredClone(row())
    expect((await release('codefix-A', { status: 'pending' })).status).toBe(409)
    expect(row()).toEqual(before)
  })

  test.each(['in_progress', 'resolved', 'dismissed', 'made-up'])('a release cannot end as %s', async (status) => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    expect((await release('codefix-A', { status })).status).toBe(400)
    expect(row().status).toBe('in_progress')
  })

  test('a release cannot write a server-owned field', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    const res = await release('codefix-A', { status: 'pending', targetRepo: 'someone/else' })
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: expect.stringContaining('targetRepo') })
    expect(h.writes).toBe(0)
  })

  test('the ending fields keep their types', async () => {
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    expect((await release('codefix-A', { agentNotes: 7 })).status).toBe(400)
    expect((await release('codefix-A', { fileChanges: 'not a list' })).status).toBe(400)
    expect(h.writes).toBe(0)
  })
})

describe('who may ask', () => {
  test('the agent names its ticket project; another project item answers like a missing one', async () => {
    item()
    const res = await call('POST', { sessionId: 'codefix-A', projectId: 'proj-other' })
    expect(res.status).toBe(404)
    expect(row().status).toBe('pending')
    expect(h.writes).toBe(0)
  })

  test('the agent must name a project', async () => {
    item()
    expect((await call('POST', { sessionId: 'codefix-A' })).status).toBe(400)
    expect(h.writes).toBe(0)
  })

  test('an unknown item is 404', async () => {
    expect((await claim('codefix-A')).status).toBe(404)
  })

  test.each([['empty', ''], ['a control character', 'codefix\n1'], ['too long', 'x'.repeat(201)], ['not a string', 42]])(
    'a session id that is %s is refused', async (_label, sessionId) => {
      item()
      expect((await call('POST', { sessionId, projectId: PROJECT })).status).toBe(400)
      expect(h.writes).toBe(0)
    })

  test('a browser caller is asked codefix:run on the item project before anything is written', async () => {
    h.internal = false
    h.eff.mockResolvedValue({ userId: 'u1' })
    h.guard.mockResolvedValue({ permission: 'codefix:run' })
    item()
    expect((await claim('codefix-A')).status).toBe(200)
    expect(h.guard).toHaveBeenCalledWith(expect.any(NextRequest), 'codefix:run', { projectId: PROJECT })
  })

  test('a browser claim the guard refuses changes nothing', async () => {
    h.internal = false
    h.eff.mockResolvedValue({ userId: 'u1' })
    h.guard.mockResolvedValue(NextResponse.json({ code: 'forbidden', permission: 'codefix:run' }, { status: 403 }))
    item()
    expect((await call('POST', { sessionId: 'codefix-A' })).status).toBe(403)
    expect(h.writes).toBe(0)
  })

  test("a browser caller can neither keep alive nor end another person's run", async () => {
    h.internal = false
    h.eff.mockResolvedValue({ userId: 'u1' })
    h.guard.mockResolvedValue({ permission: 'codefix:run' })
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    const before = structuredClone(row())
    // Even naming the holder's own session id, which a reader of the item can see.
    expect((await call('PATCH', { sessionId: 'codefix-A' })).status).toBe(404)
    expect((await call('DELETE', { sessionId: 'codefix-A', status: 'pending' })).status).toBe(404)
    expect(row()).toEqual(before)
    expect(h.writes).toBe(0)
    expect(h.guard).not.toHaveBeenCalled()
  })

  test('a browser claim on a held item is refused without naming the holder', async () => {
    h.internal = false
    h.eff.mockResolvedValue({ userId: 'u1' })
    h.guard.mockResolvedValue({ permission: 'codefix:run' })
    item({ status: 'in_progress', agentSessionId: 'codefix-A', agentHeartbeatAt: ago(MINUTE) })
    const res = await call('POST', { sessionId: 'codefix-B' })
    expect(res.status).toBe(409)
    const body = await res.json()
    expect(body).toMatchObject({ code: 'codefix_claimed' })
    expect(body).not.toHaveProperty('holder')
    expect(JSON.stringify(body)).not.toContain('codefix-A')
  })

  test('a browser caller without a session is refused before the item is read', async () => {
    h.internal = false
    h.eff.mockResolvedValue(NextResponse.json({ error: 'Unauthorized' }, { status: 401 }))
    item()
    expect((await claim('codefix-A')).status).toBe(401)
    expect(h.guard).not.toHaveBeenCalled()
  })
})
