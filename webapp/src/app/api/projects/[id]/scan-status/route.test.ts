/**
 * GET /api/projects/[id]/scan-status: every scanner's status in one answer (P2-3, P3-1).
 *
 * Real guard, can(), projectAccess() and sharing policy over the share routes' in-memory store; the
 * session, the orchestrator and the Scan Timeline bookkeeping are doubles. The route asks recon:read,
 * the permission each scanner's own status route asks, once; a project the caller cannot see and
 * one that does not exist are the same 404, and nothing is read from the orchestrator for either.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { NextRequest } from 'next/server'
import { createShareDb, shareAccount, type ShareAccount, type ShareDb } from '@/lib/authz/__testing__/shareDb'

const h = vi.hoisted(() => ({
  client: null as unknown as Record<string | symbol, unknown>,
  identity: null as null | { session: { userId: string; role: string }; principal: unknown; actingAs: unknown },
  orchestratorFetch: vi.fn(),
  reconcileStatus: vi.fn(),
  reconcileRuns: vi.fn(),
}))
vi.mock('@/lib/prisma', () => {
  const client = new Proxy({}, { get: (_t, k) => h.client[k] })
  return { default: client, prisma: client }
})
vi.mock('@/lib/session', () => ({
  getAuthzIdentity: async () => h.identity,
  getSession: async () => h.identity?.session ?? null,
  getEffectiveUser: async () => (h.identity ? { userId: ((h.identity.actingAs ?? h.identity.principal) as { id: string }).id } : null),
  mayActAs: async () => true,
  actAsInForce: async () => (h.identity?.actingAs ? { target: h.identity.actingAs, expiresAt: null } : null),
}))
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: (...a: unknown[]) => h.orchestratorFetch(...a) }))
vi.mock('@/lib/scanTimeline', () => ({
  reconcileScanJobStatus: (...a: unknown[]) => h.reconcileStatus(...a),
  reconcileRunScanJobs: (...a: unknown[]) => h.reconcileRuns(...a),
}))

import { GET } from './route'
import { SCAN_STATUS_PART_TIMEOUT_MS } from '@/lib/scanStatus'
import { LIVE_ACTIVE_POLL_MS } from '@/lib/queryKeys'
import { setFlagsForTests } from '@/lib/authz/flags'
import { setNowForTests } from '@/lib/authz/clock'
import { clearSharingPolicyCacheForTests } from '@/lib/authz/sharingPolicy'
import { clearCapabilityCachesForTests } from '@/lib/authz/capabilities'
import { clearInstanceRootCacheForTests } from '@/lib/authz/root'
import { clearPrincipalCacheForTests } from '@/lib/authz/principal'

const T0 = new Date('2026-11-20T12:00:00Z')
let db: ShareDb
const accounts: Record<string, ShareAccount> = {}

function add(account: ShareAccount) {
  accounts[account.id] = account
  db.addUser(account)
}

function signIn(id: string, actingAsId?: string) {
  const principal = accounts[id]
  h.identity = { session: { userId: id, role: principal.role }, principal, actingAs: actingAsId ? accounts[actingAsId] : null }
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
const state = (status: string) => ({ project_id: 'P1', status, current_phase: null, phase_number: null, total_phases: 4, started_at: null, completed_at: null, error: null })

/** The orchestrator's answers by path, as the scanners' own status routes read them. */
const ANSWERS: Record<string, () => Response> = {
  'recon/P1/status': () => json(state('running')),
  'recon/P1/partial/all': () => json({ project_id: 'P1', runs: [{ run_id: 'r1', tool_id: 'Naabu', status: 'running' }] }),
  'gvm/P1/status': () => json(state('idle')),
  'github-hunt/P1/status': () => json(state('completed')),
  'trufflehog/P1/all': () => json({ project_id: 'P1', runs: [{ run_id: 'github', source: 'github', status: 'running' }] }),
  'supply-chain/P1/status': () => json(state('idle')),
}

function pathOf(url: unknown): string {
  return String(url).replace(/^https?:\/\/[^/]+\//, '')
}

function answerEveryScanner(override: Record<string, () => Response | Promise<Response>> = {}) {
  h.orchestratorFetch.mockImplementation(async (url: unknown) => {
    const path = pathOf(url)
    const answer = override[path] ?? ANSWERS[path]
    if (!answer) throw new Error(`unexpected orchestrator call ${path}`)
    return answer()
  })
}

const ctx = (id: string) => ({ params: Promise.resolve({ id }) })
const read = (id = 'P1') => GET(new NextRequest(`http://localhost/api/projects/${id}/scan-status`), ctx(id))

beforeEach(() => {
  setNowForTests(() => T0)
  db = createShareDb(() => T0)
  h.client = db.client as Record<string | symbol, unknown>
  for (const k of Object.keys(accounts)) delete accounts[k]
  add(shareAccount('alice'))
  add(shareAccount('bob'))
  add(shareAccount('carol'))
  add(shareAccount('admin-1', { role: 'admin' }))
  db.addProject('P1', 'alice')
  db.addProject('P2', 'carol')
  db.addShare({ projectId: 'P1', userId: 'bob' })
  setFlagsForTests({ identity: true, permissions: true, sharing: true })
  clearSharingPolicyCacheForTests()
  clearCapabilityCachesForTests()
  clearInstanceRootCacheForTests()
  clearPrincipalCacheForTests()
  h.orchestratorFetch.mockReset()
  h.reconcileStatus.mockReset().mockResolvedValue(undefined)
  h.reconcileRuns.mockReset().mockResolvedValue(undefined)
  answerEveryScanner()
  vi.spyOn(console, 'info').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => {
  setFlagsForTests(null)
  setNowForTests(null)
  h.identity = null
  vi.restoreAllMocks()
})

describe('who reads it: the same permission as each scanner status route (recon:read)', () => {
  test('the owner reads every scanner, from each scanner\'s existing orchestrator endpoint', async () => {
    signIn('alice')
    const res = await read()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(Object.keys(body)).toEqual(['recon', 'partialRecon', 'gvm', 'githubHunt', 'trufflehog', 'supplyChain'])
    expect(body.recon).toEqual({ data: state('running'), error: null })
    expect(body.partialRecon.data.runs).toEqual([{ run_id: 'r1', tool_id: 'Naabu', status: 'running' }])
    expect(body.trufflehog.data.runs[0]).toMatchObject({ source: 'github', status: 'running' })
    expect(h.orchestratorFetch.mock.calls.map(c => pathOf(c[0])).sort()).toEqual(Object.keys(ANSWERS).sort())
  })

  test('a read collaborator of the owner\'s project reads it', async () => {
    signIn('bob')
    const res = await read()
    expect(res.status).toBe(200)
    expect((await res.json()).gvm.data.status).toBe('idle')
  })

  test('an admin reads another member\'s project by oversight, as each scanner route lets it', async () => {
    signIn('admin-1')
    expect((await read()).status).toBe(200)
  })

  test('acting as the owner reads it; acting as someone who cannot see it is the stranger\'s 404', async () => {
    signIn('admin-1', 'alice')
    expect((await read()).status).toBe(200)
    signIn('admin-1', 'carol')
    expect((await read()).status).toBe(404)
  })

  test('a stranger and a missing project get the same 404, and the orchestrator is never asked', async () => {
    signIn('carol')
    const stranger = await read('P1')
    signIn('alice')
    const missing = await read('P-missing')
    expect(stranger.status).toBe(404)
    expect(missing.status).toBe(404)
    expect(await stranger.json()).toEqual(await missing.json())
    expect(h.orchestratorFetch).not.toHaveBeenCalled()
    expect(h.reconcileStatus).not.toHaveBeenCalled()
  })

  test('signed out: 401, nothing read', async () => {
    h.identity = null
    expect((await read()).status).toBe(401)
    expect(h.orchestratorFetch).not.toHaveBeenCalled()
  })
})

describe('the scanners are read together, and one that fails does not fail the answer', () => {
  test('every scanner is asked before any of them answers', async () => {
    const pending: Array<() => void> = []
    h.orchestratorFetch.mockImplementation((url: unknown) => new Promise<Response>(resolve => {
      pending.push(() => resolve(ANSWERS[pathOf(url)]()))
    }))
    signIn('alice')
    const answer = read()
    await vi.waitFor(() => expect(pending).toHaveLength(6))
    for (const release of pending) release()
    expect((await answer).status).toBe(200)
  })

  test('an unreachable scanner is marked failed with its code; the others answer', async () => {
    const refused = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('connect ECONNREFUSED 192.0.2.10:8010'), { code: 'ECONNREFUSED' }),
    })
    answerEveryScanner({ 'gvm/P1/status': () => { throw refused } })
    signIn('alice')
    const res = await read()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.gvm).toEqual({
      data: null,
      error: { error: 'GVM status unavailable', code: 'orchestrator_unreachable', cause: 'ECONNREFUSED', status: 503 },
    })
    expect(body.recon).toEqual({ data: state('running'), error: null })
    expect(body.supplyChain.error).toBeNull()
  })

  test('a timeout is 504 orchestrator_timeout, the status the scanner\'s own route answers', async () => {
    answerEveryScanner({ 'recon/P1/status': () => { throw Object.assign(new Error('aborted due to timeout'), { name: 'TimeoutError' }) } })
    signIn('alice')
    const body = await (await read()).json()
    expect(body.recon.error).toEqual({ error: 'Recon status unavailable', code: 'orchestrator_timeout', status: 504 })
  })

  test('an orchestrator error keeps its code and status, never its text', async () => {
    answerEveryScanner({
      'trufflehog/P1/all': () => json({ detail: 'Traceback: secret-token-value', code: 'docker_unavailable' }, 500),
      'github-hunt/P1/status': () => new Response('<html>Bad Gateway</html>', { status: 502 }),
    })
    signIn('alice')
    const body = await (await read()).json()
    expect(body.trufflehog.error).toEqual({
      error: 'Secret Multiscanner status unavailable', code: 'docker_unavailable', status: 502, upstreamStatus: 500,
    })
    expect(body.githubHunt.error).toEqual({
      error: 'GitHub Hunt status unavailable', code: 'orchestrator_error', status: 502, upstreamStatus: 502,
    })
    expect(JSON.stringify(body)).not.toContain('secret-token-value')
    expect(body.partialRecon.error).toBeNull()
  })

  test('an answer that is not JSON is a failed part with the parser\'s class as its code', async () => {
    answerEveryScanner({ 'supply-chain/P1/status': () => new Response('not json', { status: 200 }) })
    signIn('alice')
    const body = await (await read()).json()
    expect(body.supplyChain.error).toEqual({ error: 'Supply-Chain status unavailable', code: 'SyntaxError', status: 500 })
    expect(body.gvm.error).toBeNull()
  })

  test('bookkeeping that throws fails its own part only', async () => {
    h.reconcileRuns.mockImplementation(async (_id: string, kind: string) => {
      if (kind === 'partial_recon') throw Object.assign(new Error('pool exhausted'), { code: 'P2024' })
    })
    signIn('alice')
    const res = await read()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.partialRecon.error).toEqual({ error: 'Partial recon list unavailable', code: 'P2024', status: 500 })
    expect(body.trufflehog.error).toBeNull()
  })
})

describe('a scanner that hangs holds no other part, and an aborted read stops its calls (W2 review, finding 4)', () => {
  /** The orchestrator's call for `hung` never answers: only its signal ends it, as fetch's does. */
  function hang(hung: string) {
    h.orchestratorFetch.mockImplementation((url: unknown, init: RequestInit) => {
      const path = pathOf(url)
      if (path !== hung) return Promise.resolve(ANSWERS[path]())
      return new Promise<Response>((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => reject(init.signal!.reason))
      })
    })
  }

  test('a part that never answers is failed at the part timeout, a 504 orchestrator_timeout; the others answer', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      hang('gvm/P1/status')
      signIn('alice')
      let answered = false
      const answer = read().then((res) => { answered = true; return res })
      await vi.advanceTimersByTimeAsync(SCAN_STATUS_PART_TIMEOUT_MS - 1)
      expect(answered).toBe(false)
      await vi.advanceTimersByTimeAsync(1)
      const res = await answer
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.gvm).toEqual({ data: null, error: { error: 'GVM status unavailable', code: 'orchestrator_timeout', status: 504 } })
      expect(body.recon).toEqual({ data: state('running'), error: null })
      expect(body.supplyChain.error).toBeNull()
      expect(body.trufflehog.error).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  test('the part timeout is well inside the poll while a scan runs', () => {
    expect(SCAN_STATUS_PART_TIMEOUT_MS).toBeLessThan(LIVE_ACTIVE_POLL_MS)
  })

  test('every orchestrator call carries the request\'s abort: an aborted read stops them all', async () => {
    hang('recon/P1/status')
    signIn('alice')
    const client = new AbortController()
    const answer = GET(new NextRequest('http://localhost/api/projects/P1/scan-status', { signal: client.signal }), ctx('P1'))
    await vi.waitFor(() => expect(h.orchestratorFetch).toHaveBeenCalledTimes(6))
    const signals = h.orchestratorFetch.mock.calls.map(c => (c[1] as RequestInit).signal!)
    expect(signals.every(sig => sig && !sig.aborted)).toBe(true)
    client.abort()
    expect(signals.every(sig => sig.aborted)).toBe(true)
    const body = await (await answer).json()
    expect(body.recon.data).toBeNull()
  })
})

describe('the Scan Timeline bookkeeping each scanner route did', () => {
  test('each status reaches its history rows, by kind, and the run lists by run', async () => {
    signIn('alice')
    await read()
    expect(h.reconcileStatus.mock.calls).toEqual(expect.arrayContaining([
      ['P1', 'running'],
      ['P1', 'idle', { kind: 'gvm' }],
      ['P1', 'completed', { kind: 'github_hunt' }],
      ['P1', 'idle', { kind: 'supply_chain' }],
    ]))
    expect(h.reconcileStatus).toHaveBeenCalledTimes(4)
    expect(h.reconcileRuns.mock.calls).toEqual(expect.arrayContaining([
      ['P1', 'partial_recon', [{ run_id: 'r1', tool_id: 'Naabu', status: 'running' }]],
      ['P1', 'trufflehog', [{ run_id: 'github', source: 'github', status: 'running' }]],
    ]))
  })

  test('a part that failed records nothing', async () => {
    answerEveryScanner({ 'gvm/P1/status': () => json({ detail: 'down' }, 503) })
    signIn('alice')
    await read()
    expect(h.reconcileStatus.mock.calls.some(c => (c[2] as { kind?: string } | undefined)?.kind === 'gvm')).toBe(false)
  })
})
