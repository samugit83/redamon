/**
 * @vitest-environment node
 *
 * The fix list follows its findings across a regrouping.
 *
 * When a run produces a group key no row carries (secret groups split per key,
 * a project import, a scan-version restore), the route used to create a fresh
 * pending row and leave the old one behind: a dismissed fix, or one a CodeFix
 * session was working on, was split from a duplicate. It now re-points the old
 * row whose findings overlap most, inside the same transaction.
 *
 * Prisma is an in-memory table. Its transaction rolls back on a throw; the
 * top-level client writes straight through, so a write made outside the
 * transaction would survive a rollback and show here.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

interface Row {
  id: string
  projectId: string
  groupKey: string | null
  status: string
  agentSessionId: string
  fixBranch: string
  prUrl: string
  title: string
  findingIds: string[]
  liveMemberCount: number
  updatedAt: Date
  [k: string]: unknown
}

const h = vi.hoisted(() => ({
  rows: [] as Row[],
  failOnCreate: false,
  seq: 0,
}))

function table(rows: () => Row[]) {
  return {
    findMany: async ({ where }: { where: { projectId: string } }) =>
      rows().filter((r) => r.projectId === where.projectId).map((r) => ({ ...r })),
    create: async ({ data }: { data: Partial<Row> }) => {
      if (h.failOnCreate) throw new Error('create failed')
      const key = data.groupKey ?? null
      if (rows().some((r) => r.projectId === data.projectId && r.groupKey === key && key !== null)) {
        throw new Error('unique (projectId, groupKey)')
      }
      const row = {
        id: `new-${++h.seq}`, status: 'pending', agentSessionId: '', fixBranch: '', prUrl: '',
        findingIds: [], liveMemberCount: 0, updatedAt: new Date(), ...data,
      } as Row
      rows().push(row)
      return row
    },
    update: async ({ where, data }: { where: { id: string }; data: Partial<Row> }) => {
      const row = rows().find((r) => r.id === where.id)
      if (!row) throw new Error('no row')
      if (data.groupKey !== undefined
          && rows().some((r) => r.id !== row.id && r.projectId === row.projectId && r.groupKey === data.groupKey)) {
        throw new Error('unique (projectId, groupKey)')
      }
      Object.assign(row, data, { updatedAt: new Date() })
      return row
    },
    delete: async ({ where }: { where: { id: string } }) => {
      const i = rows().findIndex((r) => r.id === where.id)
      if (i < 0) throw new Error('no row')
      return rows().splice(i, 1)[0]
    },
  }
}

vi.mock('@/lib/session', () => ({ isInternalRequest: () => true }))
vi.mock('@/lib/prisma', () => ({
  default: {
    triageRun: {
      findUnique: async () => ({ id: 'run-2', projectId: 'p1', status: 'publishing' }),
    },
    remediation: table(() => h.rows),
    $transaction: async (fn: (tx: unknown) => Promise<unknown>) => {
      const snapshot = h.rows.map((r) => ({ ...r, findingIds: [...r.findingIds] }))
      const working = snapshot.map((r) => ({ ...r }))
      try {
        const out = await fn({ remediation: table(() => working) })
        h.rows.length = 0
        h.rows.push(...working)
        return out
      } catch (e) {
        h.rows.length = 0
        h.rows.push(...snapshot)
        throw e
      }
    },
  },
}))

const { POST } = await import('./route')

function existing(over: Partial<Row>): Row {
  return {
    id: 'old', projectId: 'p1', groupKey: 'secret:cloud:https-app.example.com', status: 'pending',
    agentSessionId: '', fixBranch: '', prUrl: '', title: 'Old title',
    findingIds: ['s1', 's2'], liveMemberCount: 2, updatedAt: new Date('2026-10-01T00:00:00Z'),
    ...over,
  }
}

function incoming(groupKey: string, findingIds: string[], title = `Fix ${groupKey}`) {
  return { groupKey, findingIds, title, description: 'd', liveMemberCount: findingIds.length, priority: 1 }
}

async function publish(remediations: unknown[]) {
  const req = { json: async () => ({ projectId: 'p1', remediations }) } as never
  const res = await POST(req, { params: Promise.resolve({ runId: 'run-2' }) })
  return { status: res.status, stats: await res.json() }
}

beforeEach(() => {
  h.rows.length = 0
  h.failOnCreate = false
  h.seq = 0
})

describe('re-pointing a fix item across a regrouping', () => {
  test('a protected row under an old key with >= 50% overlap is re-pointed, not duplicated', async () => {
    h.rows.push(existing({ status: 'in_progress', agentSessionId: 'sess-1', fixBranch: 'fix/aws' }))
    const { stats } = await publish([incoming('secret:abc123', ['s1', 's2', 's3'])])

    expect(h.rows).toHaveLength(1)
    const row = h.rows[0]
    expect(row.id).toBe('old')
    expect(row.groupKey).toBe('secret:abc123')
    // Its words and its CodeFix state are the session's; only the facts follow.
    expect(row.title).toBe('Old title')
    expect(row.agentSessionId).toBe('sess-1')
    expect(row.findingIds).toEqual(['s1', 's2', 's3'])
    expect(stats).toMatchObject({ created: 0, repointed: 1, deleted: 0 })
  })

  test('a dismissed row stays dismissed under its new key and is never recreated', async () => {
    h.rows.push(existing({ status: 'dismissed' }))
    const { stats } = await publish([incoming('secret:abc123', ['s1', 's2'])])
    expect(h.rows.map((r) => [r.id, r.groupKey, r.status])).toEqual([['old', 'secret:abc123', 'dismissed']])
    expect(stats).toMatchObject({ created: 0, repointed: 1 })
  })

  test('an unprotected old row with overlap is re-pointed and refreshed', async () => {
    h.rows.push(existing({}))
    const { stats } = await publish([incoming('secret:abc123', ['s1', 's2'], 'Rotate exposed secret: AWS Access Key ID')])
    expect(h.rows).toHaveLength(1)
    expect(h.rows[0]).toMatchObject({
      id: 'old', groupKey: 'secret:abc123', title: 'Rotate exposed secret: AWS Access Key ID',
    })
    expect(stats).toMatchObject({ created: 0, repointed: 1, updated: 1, deleted: 0 })
  })

  test('no overlap: create as before, and the stale unprotected row goes', async () => {
    h.rows.push(existing({}))
    const { stats } = await publish([incoming('secret:abc123', ['s8', 's9'])])
    expect(h.rows.map((r) => r.groupKey)).toEqual(['secret:abc123'])
    expect(h.rows[0].id).not.toBe('old')
    expect(stats).toMatchObject({ created: 1, repointed: 0, deleted: 1 })
  })

  test('less than half the incoming group overlapping is not enough', async () => {
    h.rows.push(existing({ findingIds: ['s1'] }))
    const { stats } = await publish([incoming('secret:abc123', ['s1', 's2', 's3'])])
    expect(stats).toMatchObject({ created: 1, repointed: 0 })
  })

  test('one old row is never re-pointed to two keys', async () => {
    h.rows.push(existing({ findingIds: ['s1', 's2', 's3', 's4'], status: 'in_progress' }))
    const { stats } = await publish([
      incoming('secret:aaa', ['s1', 's2']),
      incoming('secret:bbb', ['s3', 's4']),
    ])
    expect(h.rows.filter((r) => r.id === 'old').map((r) => r.groupKey)).toEqual(['secret:aaa'])
    expect(h.rows.map((r) => r.groupKey).sort()).toEqual(['secret:aaa', 'secret:bbb'])
    expect(stats).toMatchObject({ created: 1, repointed: 1 })
  })

  test('the largest overlap wins; a tie goes to the protected row, then the newest', async () => {
    h.rows.push(
      existing({ id: 'small', groupKey: 'old:a', findingIds: ['s1', 's2'] }),
      existing({ id: 'big', groupKey: 'old:b', findingIds: ['s1', 's2', 's3'] }),
    )
    await publish([incoming('secret:new', ['s1', 's2', 's3'])])
    expect(h.rows.find((r) => r.id === 'big')?.groupKey).toBe('secret:new')

    h.rows.length = 0
    h.rows.push(
      existing({ id: 'plain-new', groupKey: 'old:a', updatedAt: new Date('2026-10-20T00:00:00Z') }),
      existing({ id: 'owned', groupKey: 'old:b', fixBranch: 'fix/x', updatedAt: new Date('2026-09-01T00:00:00Z') }),
    )
    await publish([incoming('secret:new', ['s1', 's2'])])
    expect(h.rows.find((r) => r.id === 'owned')?.groupKey).toBe('secret:new')

    h.rows.length = 0
    h.rows.push(
      existing({ id: 'older', groupKey: 'old:a', updatedAt: new Date('2026-09-01T00:00:00Z') }),
      existing({ id: 'newer', groupKey: 'old:b', updatedAt: new Date('2026-10-20T00:00:00Z') }),
    )
    await publish([incoming('secret:new', ['s1', 's2'])])
    expect(h.rows.find((r) => r.id === 'newer')?.groupKey).toBe('secret:new')
  })

  test('a row whose key this run still produces is never taken by another group', async () => {
    h.rows.push(existing({ id: 'kept', groupKey: 'secret:kept', findingIds: ['s1', 's2'] }))
    const { stats } = await publish([
      incoming('secret:kept', ['s1']),
      incoming('secret:other', ['s1', 's2']),
    ])
    expect(h.rows.find((r) => r.id === 'kept')?.groupKey).toBe('secret:kept')
    expect(stats).toMatchObject({ created: 1, repointed: 0 })
  })

  test('an existing key still updates in place', async () => {
    h.rows.push(existing({ groupKey: 'secret:abc123' }))
    const { stats } = await publish([incoming('secret:abc123', ['s1', 's2'], 'New title')])
    expect(h.rows).toHaveLength(1)
    expect(h.rows[0]).toMatchObject({ id: 'old', title: 'New title' })
    expect(stats).toMatchObject({ created: 0, repointed: 0, updated: 1 })
  })

  test('the transaction still rolls back as a unit', async () => {
    h.rows.push(existing({ status: 'in_progress', agentSessionId: 'sess-1' }))
    h.failOnCreate = true
    await expect(publish([
      incoming('secret:abc123', ['s1', 's2']),
      incoming('secret:zzz', ['s9']),
    ])).rejects.toThrow('create failed')
    expect(h.rows).toHaveLength(1)
    expect(h.rows[0]).toMatchObject({ id: 'old', groupKey: 'secret:cloud:https-app.example.com' })
  })
})

describe('the affected-asset total (CypherFix bug 2)', () => {
  const FIVE = ['a.example.test', 'b.example.test', 'c.example.test', 'd.example.test', 'e.example.test']

  function withAssets(groupKey: string, affectedAssets: string[], affectedAssetCount: unknown) {
    return { ...incoming(groupKey, ['s1', 's2']), affectedAssets, affectedAssetCount }
  }

  test('a new row stores the total beside the hosts it lists', async () => {
    await publish([withAssets('cve:cve-2021-0001', FIVE, 40)])
    expect(h.rows).toHaveLength(1)
    expect(h.rows[0]).toMatchObject({ affectedAssets: FIVE, affectedAssetCount: 40 })
  })

  test('a protected row gets the new total, and keeps its own list and words', async () => {
    h.rows.push(existing({
      groupKey: 'cve:cve-2021-0001', status: 'in_progress', agentSessionId: 'sess-1',
      affectedAssets: ['old.example.test'], affectedAssetCount: 1,
    }))
    await publish([withAssets('cve:cve-2021-0001', FIVE, 40)])
    expect(h.rows[0]).toMatchObject({
      id: 'old', title: 'Old title', affectedAssets: ['old.example.test'], affectedAssetCount: 40,
    })
  })

  test('an unprotected row is refreshed whole', async () => {
    h.rows.push(existing({
      groupKey: 'cve:cve-2021-0001', affectedAssets: ['old.example.test'], affectedAssetCount: 1,
    }))
    await publish([withAssets('cve:cve-2021-0001', FIVE, 40)])
    expect(h.rows[0]).toMatchObject({ id: 'old', affectedAssets: FIVE, affectedAssetCount: 40 })
  })

  test('a protected row this run produced no group for has its total zeroed, and keeps its list', async () => {
    h.rows.push(existing({
      groupKey: 'cve:cve-2021-0001', status: 'in_progress', agentSessionId: 'sess-1',
      affectedAssets: FIVE, affectedAssetCount: 40, liveMemberCount: 2,
    }))
    // No shared finding, so the old row is not re-pointed to the new key.
    const { stats } = await publish([{
      ...incoming('cve:cve-2021-9999', ['s8', 's9']), affectedAssets: ['z.example.test'], affectedAssetCount: 1,
    }])
    const orphan = h.rows.find((r) => r.id === 'old')
    expect(orphan).toMatchObject({
      groupKey: 'cve:cve-2021-0001', affectedAssets: FIVE, affectedAssetCount: 0, liveMemberCount: 0,
    })
    expect(stats).toMatchObject({ skipped: 1, created: 1 })
  })

  test('a missing or malformed total stores 0, and a huge one is capped', async () => {
    await publish([
      withAssets('cve:a', FIVE, undefined),
      withAssets('cve:b', FIVE, '40'),
      withAssets('cve:c', FIVE, -3),
      withAssets('cve:d', FIVE, 1e9),
    ])
    const count = (key: string) => h.rows.find((r) => r.groupKey === key)?.affectedAssetCount
    expect([count('cve:a'), count('cve:b'), count('cve:c'), count('cve:d')]).toEqual([0, 0, 0, 100000])
  })
})

describe('where an item came from: the agent\'s attack chain path', () => {
  const KEY = 'agent:sqli:/api/product/:id:id'
  const FOUND = 'Found by the RedAmon agent in 2 sessions.'

  test('a new row stores it', async () => {
    await publish([{ ...incoming(KEY, ['agent-1']), attackChainPath: FOUND }])
    expect(h.rows[0]).toMatchObject({ groupKey: KEY, attackChainPath: FOUND })
  })

  test('an unprotected row is refreshed with it, and one with none clears it', async () => {
    h.rows.push(existing({ groupKey: KEY, findingIds: ['agent-1'], attackChainPath: 'Found by the RedAmon agent in 1 session.' }))
    await publish([{ ...incoming(KEY, ['agent-1']), attackChainPath: FOUND }])
    expect(h.rows[0]).toMatchObject({ id: 'old', attackChainPath: FOUND })
    await publish([incoming(KEY, ['agent-1'])])
    expect(h.rows[0].attackChainPath).toBe('')
  })

  test('a protected row keeps its words', async () => {
    h.rows.push(existing({
      groupKey: KEY, findingIds: ['agent-1'], status: 'in_progress', agentSessionId: 'sess-1',
      attackChainPath: 'Found by the RedAmon agent in 1 session.',
    }))
    await publish([{ ...incoming(KEY, ['agent-1']), attackChainPath: FOUND }])
    expect(h.rows[0].attackChainPath).toBe('Found by the RedAmon agent in 1 session.')
  })

  test('it is capped, and anything but text stores empty', async () => {
    await publish([
      { ...incoming('agent:a:/x:', ['a1']), attackChainPath: 'x'.repeat(3000) },
      { ...incoming('agent:b:/x:', ['b1']), attackChainPath: 7 },
    ])
    const path = (key: string) => h.rows.find((r) => r.groupKey === key)?.attackChainPath as string
    expect(path('agent:a:/x:')).toHaveLength(2000)
    expect(path('agent:b:/x:')).toBe('')
  })
})

describe('root cause in code (white-box code locations)', () => {
  const KEY = 'agent:sqli:/api/search:q'
  const SINK = 'app/db.py:21 (sink search)'

  test('a new row stores them; a row without any stores []', async () => {
    await publish([{ ...incoming(KEY, ['agent-1']), codeLocations: [SINK, 7] }, incoming('cve:x', ['s1'])])
    expect(h.rows.find((r) => r.groupKey === KEY)).toMatchObject({ codeLocations: [SINK] })
    expect(h.rows.find((r) => r.groupKey === 'cve:x')).toMatchObject({ codeLocations: [] })
  })

  test('a protected row keeps the hints its fix started from', async () => {
    h.rows.push(existing({ groupKey: KEY, findingIds: ['agent-1'], status: 'in_progress', agentSessionId: 'sess-1',
      codeLocations: ['app/old.py:3'] }))
    await publish([{ ...incoming(KEY, ['agent-1']), codeLocations: [SINK] }])
    expect(h.rows[0].codeLocations).toEqual(['app/old.py:3'])
  })

  test('they are capped in number and length', async () => {
    await publish([{ ...incoming(KEY, ['agent-1']), codeLocations: Array.from({ length: 30 }, (_, i) => `f${i}.py:1${'x'.repeat(700)}`) }])
    const stored = h.rows[0].codeLocations as string[]
    expect(stored).toHaveLength(20)
    expect(stored[0]).toHaveLength(600)
  })
})
