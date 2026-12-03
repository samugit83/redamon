/**
 * The /api/insights/* routes past their guard (plan §5, §9): every graph read is
 * keyed on the project's OWNER and the project, a block that cannot be read is
 * `null` and never zeros, a failure answers `internalError` without the
 * driver's text, the caps hold, no display-only property leaves the server, a
 * member without triage:read gets the summary without its board blocks (not a
 * 403) and is refused the findings charts, and chain step content is stripped
 * below raw-data access. The graph is a double that answers by query.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'
import { DISPLAY_ONLY_PROPS } from '@/lib/secrets/secretProps'
import { clearCveCoreMemo } from './cveCoreMemo'

type Row = Record<string, unknown>
const h = vi.hoisted(() => ({
  calls: [] as Array<{ query: string; params: Record<string, unknown> }>,
  answer: (() => []) as (query: string, params: Record<string, unknown>) => Row[] | Error,
  holds: new Set<string>(['graph:read', 'triage:read']),
  access: { level: 'owner', toggles: { rawData: true } } as { level: string; toggles: { rawData: boolean } },
  refuse: null as null | number,
}))

vi.mock('@/lib/authz/guards', async (orig) => {
  const real = await orig<typeof import('@/lib/authz/guards')>()
  return {
    ...real,
    requirePermission: vi.fn(async (_req: Request, permission: string, opts: { projectId?: string | null }) => {
      if (h.refuse) return NextResponse.json({ error: 'refused', code: 'forbidden' }, { status: h.refuse })
      return {
        permission,
        effective: { userId: 'person-1' },
        capabilities: { has: (p: string) => h.holds.has(p) },
        access: { project: { id: opts.projectId, userId: 'owner-1' }, level: h.access.level, toggles: h.access.toggles, via: 'owner' },
      }
    }),
  }
})
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (query: string, params: Record<string, unknown> = {}) => {
      h.calls.push({ query, params })
      const a = h.answer(query, params)
      if (a instanceof Error) throw a
      return { records: a.map(r => ({ get: (k: string) => r[k], keys: Object.keys(r) })) }
    },
    close: async () => undefined,
  }),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    triageRun: { findUnique: async () => ({ id: 'run-1', status: 'completed_partial', startedAt: new Date('2026-11-24T21:00:00Z'), finishedAt: new Date('2026-11-24T21:30:00Z'), scoreModelVersion: 'v3.12.0' }) },
    project: { findUnique: async () => ({ ipMode: false, ipHostnameMode: null, ipHostnameInclude: [], ipHostnameExclude: [] }) },
  },
}))
vi.mock('@/lib/triageRun', () => ({
  latestPublishedRunId: async () => 'run-1',
  findLiveTriageRun: async () => null,
}))

const PID = 'p-insights'
const req = (path: string, extra = '') => new NextRequest(`http://localhost:3000/api/insights/${path}?projectId=${PID}${extra}`)
const load = async (path: string) => (await import(`./${path}/route`)).GET as (r: NextRequest) => Promise<Response>
const call = async (path: string, extra = '') => {
  const res = await (await load(path))(req(path, extra))
  return { status: res.status, body: await res.json() }
}

/** Every key anywhere in a JSON value. */
function keysOf(v: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(v)) v.forEach(x => keysOf(x, out))
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.add(k); keysOf(x, out) }
  return out
}

beforeEach(() => {
  // Each test stages its own graph; the CVE core memo would serve the last one's.
  clearCveCoreMemo()
  h.calls.length = 0
  h.answer = () => []
  h.holds = new Set(['graph:read', 'triage:read'])
  h.access = { level: 'owner', toggles: { rawData: true } }
  h.refuse = null
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => vi.restoreAllMocks())

const ROUTES = ['summary', 'findings', 'cves', 'surface', 'chains'] as const

describe('every route', () => {
  test.each(ROUTES)('%s keys every graph read on the owner and the project, never the person', async (path) => {
    const { status } = await call(path)
    expect(status).toBe(200)
    expect(h.calls.length).toBeGreaterThan(0)
    for (const c of h.calls) {
      if (/\$uid\b/.test(c.query)) expect(c.params.uid).toBe('owner-1')
      if (/\$pid\b/.test(c.query)) expect(c.params.pid).toBe(PID)
      expect(JSON.stringify(c.params)).not.toContain('person-1')
    }
  })

  test.each(ROUTES)('%s stops at its guard: a refusal reads nothing', async (path) => {
    h.refuse = 404
    const { status } = await call(path)
    expect(status).toBe(404)
    expect(h.calls).toHaveLength(0)
  })

  test.each(ROUTES)('%s answers no display-only property', async (path) => {
    // A graph that would hand a secret's raw value to anyone who asked for it by name or wholesale.
    h.answer = () => [Object.fromEntries([...DISPLAY_ONLY_PROPS].map(p => [p, 'SECRET-RAW']))]
    const { body } = await call(path)
    const keys = keysOf(body)
    for (const p of DISPLAY_ONLY_PROPS) expect(keys.has(p)).toBe(false)
    expect(JSON.stringify(body)).not.toContain('SECRET-RAW')
  })
})

describe('summary', () => {
  test('a block that cannot be read is null, never zeros; the rest still answers', async () => {
    h.answer = (q) => (q.includes("THEN 'muted'") || /AS muted/.test(q) ? new Error('Neo.TransientError: boom') : [])
    const { status, body } = await call('summary')
    expect(status).toBe(200)
    expect(body.flow).toBeNull()
    expect([body.muted, body.stale, body.leadsPending]).toEqual([null, null, null])
    expect(body.disposition).toEqual({ reportable: 0, candidate: 0, info: 0, excluded: 0 })
    expect(body.run).toMatchObject({ id: 'run-1', status: 'completed_partial', scoreModelVersion: 'v3.12.0' })
  })

  test('an unreadable disposition or judged-finding read is null, and the rest still answers', async () => {
    h.answer = (q) => (q.includes('AS disposition, ') && q.includes('AS blocker') || q.includes("WHERE bucket <> 'counted'") ? new Error('boom') : [])
    const { status, body } = await call('summary')
    expect(status).toBe(200)
    expect([body.disposition, body.blockers, body.total, body.judged]).toEqual([null, null, null, null])
    expect(body.flow).toEqual([])
  })

  test('without triage:read the board blocks are null, not a 403', async () => {
    h.holds = new Set(['graph:read'])
    const { status, body } = await call('summary')
    expect(status).toBe(200)
    expect([body.sections, body.tiers, body.decidedBy, body.boardRead]).toEqual([null, null, null, false])
    expect(body.disposition).not.toBeNull()
  })

  test('the access chip says whether step content is shown', async () => {
    h.access = { level: 'read', toggles: { rawData: false } }
    expect((await call('summary')).body.access).toEqual({ level: 'read', raw: false })
  })
})

describe('findings', () => {
  test('board data: a member without triage:read is refused, before any read', async () => {
    h.holds = new Set(['graph:read'])
    const { status } = await call('findings')
    expect(status).toBe(403)
    expect(h.calls).toHaveLength(0)
  })

  test('the scatter asks for at most 400 rows, the fix groups for a bounded set', async () => {
    await call('findings')
    const scatter = h.calls.find(c => c.query.includes('$scatterCap'))!
    expect(Number(scatter.params.scatterCap)).toBe(400)
    expect(Number(h.calls.find(c => c.query.includes('$groupCap'))!.params.groupCap)).toBeGreaterThan(0)
  })

  test('an unreadable chart is null; the others answer', async () => {
    h.answer = (q) => (q.includes('$scatterCap') ? new Error('boom') : [])
    const { body } = await call('findings')
    expect(body.scatter).toBeNull()
    expect(body.hist).toHaveLength(20)
  })
})

describe('cves', () => {
  const many = (n: number) => Array.from({ length: n }, (_, i) => ({
    id: `CVE-2099-${String(i).padStart(5, '0')}`, cvss: 5 + (i % 5), severity: null, kev: i % 7 === 0, epss: (i % 100) / 100,
    hasPoc: false, hasTemplate: false, intelAt: i % 3 === 0 ? null : '2026-11-20T00:00:00Z', cwe: 'CWE-79', cweName: 'XSS', techIds: ['1'],
  }))

  test('the scatter holds at most 300 CVEs and never one nobody looked up; a page is 50 rows', async () => {
    const rows = many(500)
    h.answer = (q) => (q.includes('$cveCap') ? rows : q.includes('AS proven') ? [{ proven: [] }] : [])
    const { body } = await call('cves')
    expect(body.scatter.length).toBeLessThanOrEqual(300)
    const lookedUp = new Set(rows.filter(r => r.intelAt).map(r => r.id))
    for (const p of body.scatter) expect(lookedUp.has(p.id)).toBe(true)
    expect(body.rows).toHaveLength(50)
    expect(body.next).toBe('50')
    expect(body.kpis.noIntel).toBe(rows.filter(r => !r.intelAt).length)
    for (const r of body.rows) if (r.intelAt === null) expect([r.kev, r.epss, r.has_poc, r.has_template]).toEqual([null, null, null, null])
  })

  test('the filter and the search narrow the rows server-side, the charts still read every CVE', async () => {
    const rows = many(60)
    h.answer = (q) => (q.includes('$cveCap') ? rows : q.includes('AS proven') ? [{ proven: [rows[1].id] }] : [])
    const { body } = await call('cves', '&filter=proven')
    expect(body.rows.map((r: { id: string }) => r.id)).toEqual([rows[1].id])
    expect(body.kpis.total).toBe(60)
    const found = await call('cves', `&q=${rows[7].id}`)
    expect(found.body.rows.map((r: { id: string }) => r.id)).toEqual([rows[7].id])
  })

  test('a CVSS stored as a Neo4j INTEGER comes back as a number, not hidden as null', async () => {
    const row = { ...many(1)[0], cvss: { low: 9, high: 0 }, intelAt: '2026-11-20T00:00:00Z', epss: 0.5 }
    h.answer = (q) => (q.includes('$cveCap') ? [row] : q.includes('AS proven') ? [{ proven: [] }] : [])
    const { body } = await call('cves')
    expect(body.rows[0].cvss).toBe(9)
    expect(body.rows[0].severity).toBe('critical')
    expect(body.scatter[0].cvss).toBe(9)
  })

  test('the CVE rows failing is an internalError, without the driver text', async () => {
    h.answer = (q) => (q.includes('$cveCap') ? new Error('Neo.ClientError.Statement.SyntaxError: secret query text') : [])
    const { status, body } = await call('cves')
    expect(status).toBe(500)
    expect(body.error).toBe('The CVE exposure could not be read')
    expect(JSON.stringify(body)).not.toContain('secret query text')
  })

  test('the proof list failing is null, never an empty list', async () => {
    h.answer = (q) => (q.includes('$evidenceCap') ? new Error('boom') : [])
    expect((await call('cves')).body.evidence).toBeNull()
  })
})

describe('surface', () => {
  test('an unreadable block fails the answer rather than show zeros', async () => {
    h.answer = (q) => (q.includes('AS bucket') ? new Error('boom') : [])
    const { status, body } = await call('surface')
    expect(status).toBe(500)
    expect(body.error).toBe('The attack surface could not be read')
  })
})

describe('chains', () => {
  const stepNode = { labels: ['ChainStep'], properties: { iteration: 1, tool_name: 'execute_curl', success: true, output_summary: 'RAW OUTPUT', thought: 'RAW THOUGHT', tool_args_summary: 'RAW ARGS' } }
  const failNode = { labels: ['ChainFailure'], properties: { failure_type: 'exploit_failed', tool_name: 'execute_curl', lesson_learned: 'RAW LESSON', error_message: 'RAW ERROR', chain_id: 'c1' } }
  const findingNode = { labels: ['ChainFinding'], properties: { finding_type: 'exploit_success', title: 'Shell', commands_used: 'RAW CMD', password: 'RAW PASSWORD' } }
  const chainNode = { labels: ['AttackChain'], properties: { chain_id: 'c1', title: 'A chain', final_outcome: 'RAW OUTCOME' } }
  const answer = (q: string): Row[] => {
    if (q.includes('$stepCap')) return [{ node: stepNode, targets: ['192.0.2.10'], produced: [{ node: findingNode, confirms: 'f-1' }], failures: [failNode] }]
    if (q.includes('AS node LIMIT 1')) return [{ node: chainNode }]
    if (q.includes('$failureCap')) return [{ node: failNode, chain: 'A chain' }]
    return []
  }

  test('below raw-data access the step content is not sent; the structure is', async () => {
    h.access = { level: 'read', toggles: { rawData: false } }
    h.answer = answer
    const { status, body } = await call('chains', '&chain=c1')
    expect(status).toBe(200)
    expect(JSON.stringify(body)).not.toMatch(/RAW /)
    expect(body.raw).toBe(false)
    expect(body.steps[0]).toMatchObject({ iteration: 1, tool: 'execute_curl', success: true, output: null, targets: ['192.0.2.10'] })
    expect(body.steps[0].produced[0]).toMatchObject({ type: 'exploit_success', confirms: 'f-1' })
    expect(body.failures[0]).toMatchObject({ type: 'exploit_failed', lesson: null })
  })

  test('at raw-data access the owner reads it', async () => {
    h.answer = answer
    const { body } = await call('chains', '&chain=c1')
    expect(body.steps[0].output).toBe('RAW OUTPUT')
    expect(body.failures[0].lesson).toBe('RAW LESSON')
    expect(body.finalOutcome).toBe('RAW OUTCOME')
  })

  test('a read share with Raw data & files reads it too', async () => {
    h.access = { level: 'read', toggles: { rawData: true } }
    h.answer = answer
    expect((await call('chains', '&chain=c1')).body.steps[0].output).toBe('RAW OUTPUT')
  })
})
