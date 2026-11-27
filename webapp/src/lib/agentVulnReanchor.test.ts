/**
 * The webapp's call to the agent's re-anchor (plan §4.4): the master key, the
 * project's owner as the tenant, a deadline, and an outcome instead of a throw,
 * since its callers (activation, import) already committed their rebuild.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { REANCHOR_TIMEOUT_MS, reanchorAgentVulnerabilities } from './agentVulnReanchor'

const fetchMock = vi.fn()

function undiciFailure(code: string): TypeError {
  const err = new TypeError('fetch failed')
  const cause = new Error(`${code} agent`) as NodeJS.ErrnoException
  cause.code = code
  ;(err as TypeError & { cause?: unknown }).cause = cause
  return err
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  process.env.INTERNAL_API_KEY = 'test-internal-key'
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  delete process.env.INTERNAL_API_KEY
})

describe('reanchorAgentVulnerabilities', () => {
  test('posts the project and its owner to the master-key route, with a deadline', async () => {
    fetchMock.mockResolvedValue(json(200, { ok: true, selected: 3, unanchored: 0, exact: 3 }))
    const timeout = vi.spyOn(AbortSignal, 'timeout')
    expect(await reanchorAgentVulnerabilities('p1', 'owner-1')).toEqual({ ok: true, selected: 3, unanchored: 0 })
    const [url, init] = fetchMock.mock.calls[0]
    expect(String(url)).toMatch(/\/graph\/agent-vulnerabilities\/reanchor$/)
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body)).toEqual({ project_id: 'p1', user_id: 'owner-1' })
    expect(init.headers['x-internal-key']).toBe('test-internal-key')
    expect(init.signal).toBeDefined()
    expect(timeout).toHaveBeenCalledWith(REANCHOR_TIMEOUT_MS)
  })

  test('a caller may shorten the deadline, and the default stays the long one', async () => {
    fetchMock.mockImplementation(async () => json(200, { ok: true, selected: 1, unanchored: 0 }))
    const timeout = vi.spyOn(AbortSignal, 'timeout')
    await reanchorAgentVulnerabilities('p1', 'owner-1', 15_000)
    expect(timeout).toHaveBeenLastCalledWith(15_000)
    await reanchorAgentVulnerabilities('p1', 'owner-1')
    expect(timeout).toHaveBeenLastCalledWith(REANCHOR_TIMEOUT_MS)
  })

  test('the deadline outlasts a re-anchor of thousands of findings (~13.5 ms each)', () => {
    // 5,000 agent findings re-anchored after a full rebuild, with room to spare:
    // a shorter deadline reported a false reanchor_failed on every activation.
    expect(REANCHOR_TIMEOUT_MS).toBeGreaterThanOrEqual(5_000 * 13.5 * 1.5)
    expect(REANCHOR_TIMEOUT_MS).toBe(120_000)
  })

  test('an agent error answers its code', async () => {
    fetchMock.mockResolvedValue(json(503, { error: 'x', code: 'reanchor_failed' }))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'reanchor_failed' })
    fetchMock.mockResolvedValue(new Response('<html>bad gateway</html>', { status: 502 }))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'http_502' })
    fetchMock.mockResolvedValue(json(200, { selected: 1 }))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'http_200' })
  })

  test('a timeout and an unreachable agent are outcomes, never a throw', async () => {
    const timeout = new Error('The operation was aborted due to timeout')
    timeout.name = 'TimeoutError'
    fetchMock.mockRejectedValue(timeout)
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'timeout' })
    fetchMock.mockRejectedValue(undiciFailure('ETIMEDOUT'))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'timeout' })
    fetchMock.mockRejectedValue(undiciFailure('ECONNREFUSED'))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: false, code: 'ECONNREFUSED' })
  })

  test('a count that is not a number reads as 0', async () => {
    fetchMock.mockResolvedValue(json(200, { ok: true, selected: 'many', unanchored: null }))
    expect(await reanchorAgentVulnerabilities('p1', 'o')).toEqual({ ok: true, selected: 0, unanchored: 0 })
  })
})
