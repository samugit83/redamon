/**
 * GET /api/system/stats: an orchestrator that failed says how.
 *
 * Both failures used to answer a fixed 503 sentence, so "the orchestrator is
 * down" and "the orchestrator answered 500" read the same in the footer meter.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { NextResponse } from 'next/server'
// The route reads the session first (HD-10); most tests are about a signed-in account.
const { mockRequireSession } = vi.hoisted(() => ({ mockRequireSession: vi.fn() }))
vi.mock('@/lib/session', () => ({ requireSession: () => mockRequireSession() }))

const mockOrchestratorFetch = vi.fn()
vi.mock('@/lib/orchestrator', () => ({
  orchestratorFetch: (...a: unknown[]) => mockOrchestratorFetch(...a),
}))

import { GET } from './route'

beforeEach(() => {
  vi.clearAllMocks()
  mockRequireSession.mockResolvedValue({ userId: 'u1', role: 'standard' })
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => vi.restoreAllMocks())

describe('GET /api/system/stats', () => {
  test('an orchestrator that answered an error: 503 with its status and code', async () => {
    mockOrchestratorFetch.mockResolvedValue(new Response('Internal Server Error', { status: 500 }))
    const res = await GET()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({
      error: 'Failed to fetch system stats', code: 'orchestrator_error', upstreamStatus: 500,
    })
  })

  test('an orchestrator that never answered: 503 with the errno', async () => {
    const err = new TypeError('fetch failed')
    ;(err as TypeError & { cause?: unknown }).cause = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })
    mockOrchestratorFetch.mockRejectedValue(err)
    const res = await GET()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({
      error: 'Failed to connect to backend services', code: 'orchestrator_unreachable', cause: 'ECONNREFUSED',
    })
  })

  test('an orchestrator that hung: 504', async () => {
    mockOrchestratorFetch.mockRejectedValue(new DOMException('The operation was aborted due to timeout', 'TimeoutError'))
    const res = await GET()
    expect(res.status).toBe(504)
    expect((await res.json()).code).toBe('orchestrator_timeout')
  })

  test('stats that came back are passed through', async () => {
    mockOrchestratorFetch.mockResolvedValue(new Response(JSON.stringify({ cpu: { percent: 5, cores: 4 } }), { status: 200 }))
    const res = await GET()
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ cpu: { percent: 5, cores: 4 } })
  })
})

/**
 * API-7 / SHELL-5: every signed-in tab polls this route, and the numbers are the host's. One
 * orchestrator read serves every request that arrives while it runs, a good answer is reused for
 * 2 s, and the session is still checked on every request. Each test loads a fresh copy of the
 * route, so no answer is left over from another test.
 */
describe('GET /api/system/stats: one orchestrator read for many callers', () => {
  const STATS = { cpu: { percent: 7, cores: 8 } }
  const ok = () => new Response(JSON.stringify(STATS), { status: 200 })

  async function freshRoute() {
    vi.resetModules()
    return (await import('./route')).GET
  }

  afterEach(() => vi.useRealTimers())

  test('requests that arrive while a read runs share it', async () => {
    const get = await freshRoute()
    let answer!: (r: Response) => void
    mockOrchestratorFetch.mockReturnValue(new Promise<Response>((r) => { answer = r }))
    const pending = [get(), get(), get()]
    // Each request awaits its session check before it reaches the shared read.
    await vi.waitFor(() => expect(mockOrchestratorFetch).toHaveBeenCalledTimes(1))
    answer(ok())
    const answers = await Promise.all(pending)
    expect(mockOrchestratorFetch).toHaveBeenCalledTimes(1)
    for (const res of answers) {
      expect(res.status).toBe(200)
      expect(await res.json()).toEqual(STATS)
    }
  })

  test('a good answer serves for 2 s, then the orchestrator is read again', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))
    const get = await freshRoute()
    mockOrchestratorFetch.mockImplementation(async () => ok())
    await get()
    vi.setSystemTime(new Date('2026-01-01T00:00:01.999Z'))
    expect((await get()).status).toBe(200)
    expect(mockOrchestratorFetch).toHaveBeenCalledTimes(1)
    vi.setSystemTime(new Date('2026-01-01T00:00:02Z'))
    expect(await (await get()).json()).toEqual(STATS)
    expect(mockOrchestratorFetch).toHaveBeenCalledTimes(2)
  })

  test('a failure goes to the requests that waited on it, and is not kept', async () => {
    const get = await freshRoute()
    let answer!: (r: Response) => void
    mockOrchestratorFetch.mockReturnValueOnce(new Promise<Response>((r) => { answer = r }))
    const pending = [get(), get()]
    await vi.waitFor(() => expect(mockOrchestratorFetch).toHaveBeenCalledTimes(1))
    answer(new Response('Internal Server Error', { status: 500 }))
    for (const res of await Promise.all(pending)) {
      expect(res.status).toBe(503)
      expect((await res.json()).code).toBe('orchestrator_error')
    }
    mockOrchestratorFetch.mockResolvedValueOnce(ok())
    expect((await get()).status).toBe(200)
    expect(mockOrchestratorFetch).toHaveBeenCalledTimes(2)
  })

  test('a kept answer never reaches a request whose session is refused', async () => {
    const get = await freshRoute()
    mockOrchestratorFetch.mockImplementation(async () => ok())
    expect((await get()).status).toBe(200)
    mockRequireSession.mockResolvedValueOnce(NextResponse.json({ error: 'Unauthorized' }, { status: 401 }))
    const refused = await get()
    expect(refused.status).toBe(401)
    expect(await refused.json()).toEqual({ error: 'Unauthorized' })
    expect(mockRequireSession).toHaveBeenCalledTimes(2)
    expect(mockOrchestratorFetch).toHaveBeenCalledTimes(1)
  })
})
