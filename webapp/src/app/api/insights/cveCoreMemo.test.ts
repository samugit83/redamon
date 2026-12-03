/**
 * /api/insights/summary and /api/insights/cves share one readCveCore (INS-2): one read for both on
 * the page's mount and for the searches typed after it, keyed by the project, its owner and the
 * reader's view class, so readers whose view differs never share one. The core's queries bind the
 * owner and the project. /cves runs its reads side by side, each on a session of its own.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'
import { cveCitationsCypher, cveRowsCypher, proofEvidenceCypher, provenCvesCypher, techHostsCypher } from '@/lib/insights/queries'

type Access = { level: string; toggles: { rawData: boolean } }
const OWNER: Access = { level: 'owner', toggles: { rawData: true } }
const READ_SHARE: Access = { level: 'read', toggles: { rawData: false } }
const RAW_SHARE: Access = { level: 'read', toggles: { rawData: true } }

const h = vi.hoisted(() => ({
  calls: [] as Array<{ query: string; params: Record<string, unknown>; session: number }>,
  sessions: 0,
  running: 0,
  peak: 0,
  gate: null as null | Promise<void>,
  access: null as unknown as { level: string; toggles: { rawData: boolean } },
  tenant: 'owner-1',
  refuse: null as null | number,
}))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: vi.fn(async (_req: Request, permission: string, opts: { projectId?: string | null }) => {
    if (h.refuse) return NextResponse.json({ error: 'Not found' }, { status: h.refuse })
    return {
      permission,
      effective: { userId: 'person-1' },
      capabilities: { has: () => true },
      access: { project: { id: opts.projectId, userId: h.tenant }, level: h.access.level, toggles: h.access.toggles, via: 'owner' },
    }
  }),
}))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => {
    const session = ++h.sessions
    return {
      run: async (query: string, params: Record<string, unknown> = {}) => {
        h.calls.push({ query, params, session })
        h.running++
        h.peak = Math.max(h.peak, h.running)
        try {
          if (h.gate) await h.gate
          return { records: [] }
        } finally {
          h.running--
        }
      },
      close: async () => undefined,
    }
  },
}))
vi.mock('@/lib/prisma', () => ({ default: { triageRun: { findUnique: async () => null } } }))
vi.mock('@/lib/triageRun', () => ({ latestPublishedRunId: async () => null, findLiveTriageRun: async () => null }))

import { invalidateCache } from '@/app/api/graph/cache'
import { clearCveCoreMemo } from './cveCoreMemo'
import { GET as summaryGET } from './summary/route'
import { GET as cvesGET } from './cves/route'

const CORE = [provenCvesCypher(), cveCitationsCypher(), cveRowsCypher()]
const coreReads = () => h.calls.filter(c => CORE.includes(c.query))
/** How many times the three core queries ran, as whole reads. */
const coreRuns = () => coreReads().filter(c => c.query === CORE[0]).length

const ask = (route: 'summary' | 'cves', pid = 'p1', extra = '') => {
  const req = new NextRequest(`http://localhost:3000/api/insights/${route}?projectId=${pid}${extra}`)
  return route === 'summary' ? summaryGET(req) : cvesGET(req)
}
async function as(access: Access, route: 'summary' | 'cves', pid = 'p1', extra = '') {
  h.access = access
  const res = await ask(route, pid, extra)
  expect(res.status).toBe(200)
  return res
}

beforeEach(() => {
  clearCveCoreMemo()
  h.calls.length = 0
  h.sessions = 0
  h.running = 0
  h.peak = 0
  h.gate = null
  h.access = OWNER
  h.tenant = 'owner-1'
  h.refuse = null
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  clearCveCoreMemo()
  vi.restoreAllMocks()
})

describe('the memo is shared between /summary and /cves', () => {
  test('/summary then /cves of one reader read the core once', async () => {
    await as(OWNER, 'summary')
    await as(OWNER, 'cves')
    expect(coreRuns()).toBe(1)
  })

  test('/summary and /cves asked together read the core once', async () => {
    let release!: () => void
    h.gate = new Promise<void>(r => { release = r })
    h.access = OWNER
    const both = [ask('summary'), ask('cves')]
    await new Promise(r => setTimeout(r, 5))
    release()
    const [a, b] = await Promise.all(both)
    expect([a.status, b.status]).toEqual([200, 200])
    expect(coreRuns()).toBe(1)
  })

  test('each keystroke of a CVE search reuses the core', async () => {
    for (const q of ['C', 'CV', 'CVE-2']) await as(OWNER, 'cves', 'p1', `&q=${q}`)
    expect(coreRuns()).toBe(1)
  })

  test('the core binds the owner and the project, never the person reading', async () => {
    await as(READ_SHARE, 'cves')
    expect(coreReads()).toHaveLength(3)
    for (const c of coreReads()) {
      expect(c.query).toMatch(/\$uid\b/)
      expect(c.query).toMatch(/\$pid\b/)
      expect(c.params).toMatchObject({ pid: 'p1', uid: 'owner-1' })
      expect(JSON.stringify(c.params)).not.toContain('person-1')
    }
  })
})

describe('the memo is never shared across readers whose view differs', () => {
  test('the owner and a Read share without Raw data read it once each', async () => {
    await as(OWNER, 'summary')
    await as(READ_SHARE, 'summary')
    await as(READ_SHARE, 'cves')
    await as(OWNER, 'cves')
    expect(coreRuns()).toBe(2)
  })

  test('a share with Raw data & files reads what the owner reads, and shares it', async () => {
    await as(OWNER, 'summary')
    await as(RAW_SHARE, 'cves')
    expect(coreRuns()).toBe(1)
  })

  test('another project, or the same project id under another owner, is another read', async () => {
    await as(OWNER, 'cves', 'p1')
    await as(OWNER, 'cves', 'p2')
    h.tenant = 'owner-2'
    await as(OWNER, 'cves', 'p1')
    expect(coreRuns()).toBe(3)
  })

  test('a refused reader reads nothing, memo or not', async () => {
    await as(OWNER, 'cves')
    h.refuse = 404
    const calls = h.calls.length
    expect((await ask('cves')).status).toBe(404)
    expect((await ask('summary')).status).toBe(404)
    expect(h.calls.length).toBe(calls)
  })
})

describe('the memo follows the graph', () => {
  test('a graph invalidation of the project (a mute, a verdict) drops it: the next ask reads again', async () => {
    await as(OWNER, 'cves')
    invalidateCache('p1')
    await as(OWNER, 'summary')
    expect(coreRuns()).toBe(2)
  })

  test('an invalidation of another project keeps it', async () => {
    await as(OWNER, 'cves')
    invalidateCache('p2')
    await as(OWNER, 'summary')
    expect(coreRuns()).toBe(1)
  })
})

describe('/cves reads side by side', () => {
  test('the core, the technology hosts and the proof list run at once, each on its own session', async () => {
    let release!: () => void
    h.gate = new Promise<void>(r => { release = r })
    h.access = OWNER
    const pending = ask('cves')
    await new Promise(r => setTimeout(r, 5))
    // The core's first query, the hosts and the proof list are all in flight before any returns.
    expect(h.running).toBe(3)
    release()
    expect((await pending).status).toBe(200)
    const sessionOf = (q: string) => h.calls.filter(c => c.query === q).map(c => c.session)
    const coreSessions = new Set(coreReads().map(c => c.session))
    expect(coreSessions.size).toBe(1)
    const [core] = coreSessions
    const [hosts] = sessionOf(techHostsCypher())
    const [proof] = sessionOf(proofEvidenceCypher())
    expect(new Set([core, hosts, proof]).size).toBe(3)
  })
})
