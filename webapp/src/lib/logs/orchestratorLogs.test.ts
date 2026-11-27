/**
 * The webapp's client for the orchestrator's log routes (LOGS_MANAGEMENT §6, CONTRACTS §5): each
 * call's method, URL and key, the contract's answers and errors, and the timeout. The real
 * orchestratorFetch; fetch is the double.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'

// vitest.setup.ts gives every other test a no-op double of the two deletes.
vi.unmock('./orchestratorLogs')

import {
  BAD_ANSWER, ORCHESTRATOR_ERROR, OrchestratorLogsError, deleteProjectLogs, deleteSessionLogs, logsFailure,
} from './orchestratorLogs'

const BASE = 'http://orchestrator.test:8010'
const KEY = 'orchestrator-key-for-test'

let fetchMock: ReturnType<typeof vi.fn>

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

function lastCall(): { url: string; init: RequestInit } {
  const [url, init] = fetchMock.mock.calls.at(-1)!
  return { url: String(url), init: init as RequestInit }
}

beforeEach(() => {
  vi.stubEnv('RECON_ORCHESTRATOR_URL', BASE)
  vi.stubEnv('ORCHESTRATOR_API_KEY', KEY)
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe('deleteProjectLogs', () => {
  test('DELETE /logs/projects/{pid} with the orchestrator key; answers removed and bytes', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: true, bytes: 4096 }))
    expect(await deleteProjectLogs('p1')).toEqual({ removed: true, bytes: 4096 })
    expect(fetchMock).toHaveBeenCalledOnce()
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1`)
    expect(init.method).toBe('DELETE')
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
    expect(init.redirect).toBe('manual')
  })

  test('the project id is URL-encoded into one segment', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: false, bytes: 0 }))
    await deleteProjectLogs('a/b?c#d')
    expect(lastCall().url).toBe(`${BASE}/logs/projects/a%2Fb%3Fc%23d`)
  })
})

describe('deleteSessionLogs', () => {
  test('DELETE /logs/projects/{pid}/agent/{session} with the orchestrator key; answers removed', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: true }))
    expect(await deleteSessionLogs('p1', 'session-1')).toEqual({ removed: true })
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1/agent/session-1`)
    expect(init.method).toBe('DELETE')
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
    expect(init.redirect).toBe('manual')
  })

  test('a folder already gone is removed: false, not an error', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: false }))
    expect(await deleteSessionLogs('p1', 's1')).toEqual({ removed: false })
  })

  test('the raw session id goes out URL-encoded, each id in its own segment', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: true }))
    await deleteSessionLogs('p 1', 'a/../b c%2e')
    expect(lastCall().url).toBe(`${BASE}/logs/projects/p%201/agent/a%2F..%2Fb%20c%252e`)
  })

  test.each(['', '.', '..'])('a session id of %j is refused before any call (fetch would collapse it into a wider path)', async (sid) => {
    const err = await deleteSessionLogs('p1', sid).catch(e => e)
    expect(err).toBeInstanceOf(OrchestratorLogsError)
    expect([err.status, err.code]).toEqual([null, 'invalid_id'])
    expect(logsFailure(err)).toEqual({ code: 'invalid_id' })
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test.each(['', '..'])('a project id of %j is refused the same way', async (pid) => {
    await expect(deleteProjectLogs(pid)).rejects.toMatchObject({ code: 'invalid_id', status: null })
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('errors the caller can report', () => {
  test.each([
    [503, { detail: 'logs_unavailable' }, 'logs_unavailable'],
    [400, { detail: 'invalid_id' }, 'invalid_id'],
    [404, { detail: 'not_found' }, 'not_found'],
    [404, { detail: 'Not Found' }, ORCHESTRATOR_ERROR],
    [401, { detail: 'Invalid or missing X-Orchestrator-Key' }, ORCHESTRATOR_ERROR],
    [500, { detail: 'Traceback ... /redamon-logs/projects/p1' }, ORCHESTRATOR_ERROR],
  ])('HTTP %i %o: code %s with the status, never the body text', async (status, body, code) => {
    fetchMock.mockResolvedValue(json(status, body))
    const err = await deleteSessionLogs('p1', 's1').catch(e => e)
    expect(err).toBeInstanceOf(OrchestratorLogsError)
    expect(logsFailure(err)).toEqual({ code, status })
    expect(err.message).not.toContain('Traceback')
  })

  test('a non-JSON error page is orchestrator_error', async () => {
    fetchMock.mockResolvedValue(new Response('<html>Bad gateway</html>', { status: 502 }))
    await expect(deleteProjectLogs('p1')).rejects.toMatchObject({ status: 502, code: ORCHESTRATOR_ERROR })
  })

  test('a redirect is not followed and is an error', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 307, headers: { Location: `${BASE}/logs/projects/p1` } }))
    await expect(deleteSessionLogs('p1', 's1')).rejects.toMatchObject({ status: 307, code: ORCHESTRATOR_ERROR })
    expect(fetchMock).toHaveBeenCalledOnce()
  })

  test.each([
    ['not JSON', new Response('ok', { status: 200 })],
    ['no success', json(200, { removed: true, bytes: 1 })],
    ['removed not a boolean', json(200, { success: true, removed: 'yes', bytes: 1 })],
    ['no bytes', json(200, { success: true, removed: true })],
  ])('a 2xx outside the contract (%s) is orchestrator_bad_answer', async (_name, res) => {
    fetchMock.mockResolvedValue(res)
    await expect(deleteProjectLogs('p1')).rejects.toMatchObject({ status: 200, code: BAD_ANSWER })
  })

  test('an orchestrator that refuses the connection is orchestrator_unreachable, with the errno', async () => {
    const refused = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
    })
    fetchMock.mockRejectedValue(refused)
    const err = await deleteSessionLogs('p1', 's1').catch(e => e)
    expect(err).toBe(refused)
    expect(logsFailure(err)).toEqual({ code: 'orchestrator_unreachable' })
  })
})

describe('the timeout', () => {
  test('every call carries orchestratorFetch\'s 30 s abort signal, and an abort is orchestrator_timeout', async () => {
    const controller = new AbortController()
    const timeout = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(controller.signal)
    // A hung orchestrator: the answer never comes, only the abort ends the call.
    fetchMock.mockImplementation((_url: string, init: RequestInit) => new Promise((_resolve, reject) => {
      init.signal!.addEventListener('abort', () => reject(init.signal!.reason))
    }))
    const pending = deleteProjectLogs('p1').catch(e => e)
    expect(timeout).toHaveBeenCalledWith(30_000)
    expect(lastCall().init.signal).toBe(controller.signal)
    controller.abort(new DOMException('The operation was aborted due to timeout', 'TimeoutError'))
    const err = await pending
    expect(err.name).toBe('TimeoutError')
    expect(logsFailure(err)).toEqual({ code: 'orchestrator_timeout' })
  })
})
