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
  BAD_ANSWER, ORCHESTRATOR_ERROR, OrchestratorLogsError, deleteLogEntries, deletePluginLogGroup, deleteProjectLogs, deleteSessionLogs,
  listProjectLogs, logsErrorResponse, logsFailure, openLogContent, openLogDownload, openLogsZip,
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

describe('deletePluginLogGroup', () => {
  test('one group of one project; a group of the core or one in use is the orchestrator\'s to refuse', async () => {
    fetchMock.mockResolvedValue(json(200, { success: true, removed: true }))
    expect(await deletePluginLogGroup('p1', 'example_jobs')).toEqual({ removed: true })
    expect([lastCall().url, lastCall().init.method]).toEqual([`${BASE}/logs/projects/p1/plugin-groups/example_jobs`, 'DELETE'])
    fetchMock.mockResolvedValue(json(409, { detail: 'log_in_use' }))
    await expect(deletePluginLogGroup('p1', 'example_jobs')).rejects.toMatchObject({ status: 409, code: 'log_in_use' })
    fetchMock.mockClear()
    await expect(deletePluginLogGroup('p1', '..')).rejects.toMatchObject({ status: null, code: 'invalid_id' })
    expect(fetchMock).not.toHaveBeenCalled()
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

// The project log routes' calls (P2a): list, content, download, zip and the delete of entries.
const ENTRY = {
  id: 'recon/20261126T190112Z_r1', group: 'recon', stem: '20261126T190112Z_r1', bytes: 10, in_use: true,
  compressed: false, detail: 'redacted', meta: { status: 'running', actor_user_id: 'u1' },
}

describe('listProjectLogs', () => {
  test('GET /logs/projects/{pid} with the key; the entries in the webapp\'s shape', async () => {
    fetchMock.mockResolvedValue(json(200, { project_id: 'p1', available: true, usage_bytes: 42, entries: [ENTRY] }))
    expect(await listProjectLogs('p1')).toEqual({
      available: true, usageBytes: 42,
      entries: [{ id: ENTRY.id, group: 'recon', stem: ENTRY.stem, bytes: 10, inUse: true, compressed: false, detail: 'redacted', meta: ENTRY.meta }],
    })
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1`)
    expect(init.method).toBe('GET')
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
    expect(init.redirect).toBe('manual')
  })

  test('an entry the contract would not name is left out; a bad meta reads as null, not an error', async () => {
    fetchMock.mockResolvedValue(json(200, {
      available: false, usage_bytes: 0, entries: [
        { ...ENTRY, meta: 'not an object', detail: 'weird', in_use: 'yes' },
        { ...ENTRY, id: 'system/agent', group: 'system', stem: 'agent' },
        { ...ENTRY, id: 'recon/other' },
        { ...ENTRY, id: 'recon/a.b', stem: 'a.b' },
        { ...ENTRY, bytes: -1 },
        null,
      ],
    }))
    const { entries } = await listProjectLogs('p1')
    expect(entries).toEqual([{ id: ENTRY.id, group: 'recon', stem: ENTRY.stem, bytes: 10, inUse: false, compressed: false, detail: 'none', meta: null }])
  })

  test.each(['none', 'raw', 'redacted', 'oversize'])('detail %s is passed through as it is (CONTRACTS §2)', async (detail) => {
    fetchMock.mockResolvedValue(json(200, { available: true, usage_bytes: 0, entries: [{ ...ENTRY, detail }] }))
    expect((await listProjectLogs('p1')).entries.map((e) => e.detail)).toEqual([detail])
  })

  test.each([
    ['no entries list', { available: true, usage_bytes: 0 }],
    ['no available', { usage_bytes: 0, entries: [] }],
    ['usage not a count', { available: true, usage_bytes: '1', entries: [] }],
  ])('%s is orchestrator_bad_answer', async (_name, body) => {
    fetchMock.mockResolvedValue(json(200, body))
    await expect(listProjectLogs('p1')).rejects.toMatchObject({ status: 200, code: BAD_ANSWER })
  })

  test('503 logs_unavailable keeps its code', async () => {
    fetchMock.mockResolvedValue(json(503, { detail: 'logs_unavailable' }))
    await expect(listProjectLogs('p1')).rejects.toMatchObject({ status: 503, code: 'logs_unavailable' })
  })
})

describe('the streaming calls', () => {
  const text = (body: string, headers: Record<string, string> = {}) => new Response(body, { status: 200, headers })

  test('content: tail alone, each part of the id in its own encoded segment, the caller\'s signal combined with a header timer', async () => {
    fetchMock.mockResolvedValue(text('a\nb\n', { 'X-Log-Next-Offset': '4' }))
    const caller = new AbortController()
    const res = await openLogContent('p1', 'agent', 'h--abc', { tail: 50 }, caller.signal)
    expect(await res.text()).toBe('a\nb\n')
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1/agent/h--abc/content?tail=50`)
    expect(init.method).toBe('GET')
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
    expect(init.signal).not.toBe(caller.signal)
    expect(init.signal!.aborted).toBe(false)
    caller.abort()
    expect(init.signal!.aborted).toBe(true)
  })

  test('content: offset and limit; none gives no query', async () => {
    fetchMock.mockResolvedValue(text(''))
    await openLogContent('p1', 'recon', 's1', { offset: 0, limit: 1024 })
    expect(lastCall().url).toBe(`${BASE}/logs/projects/p1/recon/s1/content?offset=0&limit=1024`)
    await openLogContent('p1', 'recon', 's1', {})
    expect(lastCall().url).toBe(`${BASE}/logs/projects/p1/recon/s1/content`)
  })

  test('the header wait is bounded at 30 s: a hung orchestrator ends as orchestrator_timeout', async () => {
    vi.useFakeTimers()
    try {
      fetchMock.mockImplementation((_url: string, init: RequestInit) => new Promise((_resolve, reject) => {
        init.signal!.addEventListener('abort', () => reject(init.signal!.reason))
      }))
      const pending = openLogDownload('p1', 'recon', 's1', false).catch(e => e)
      await vi.advanceTimersByTimeAsync(30_000)
      const err = await pending
      expect(err.name).toBe('TimeoutError')
      expect(logsFailure(err)).toEqual({ code: 'orchestrator_timeout' })
    } finally {
      vi.useRealTimers()
    }
  })

  test('a stream whose headers came in time is never cut at 30 s: the header timer ends with the headers', async () => {
    vi.useFakeTimers()
    try {
      fetchMock.mockImplementation(async () => text('a long log\n'))
      const caller = new AbortController()
      await openLogContent('p1', 'recon', 's1', { tail: 1 }, caller.signal)
      await openLogDownload('p1', 'recon', 's1', true, caller.signal)
      await openLogsZip('p1', ['recon/a'])
      await vi.advanceTimersByTimeAsync(10 * 60_000)
      expect(fetchMock).toHaveBeenCalledTimes(3)
      for (const [, init] of fetchMock.mock.calls) expect((init as RequestInit).signal!.aborted).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })

  test('download: bundle=0 or bundle=1', async () => {
    fetchMock.mockResolvedValue(text('x'))
    await openLogDownload('p1', 'gvm', 's1', false)
    expect(lastCall().url).toBe(`${BASE}/logs/projects/p1/gvm/s1/download?bundle=0`)
    await openLogDownload('p1', 'gvm', 's1', true)
    expect(lastCall().url).toBe(`${BASE}/logs/projects/p1/gvm/s1/download?bundle=1`)
  })

  test('zip: POST the ids as JSON', async () => {
    fetchMock.mockResolvedValue(new Response('PK', { status: 200, headers: { 'Content-Type': 'application/zip' } }))
    await openLogsZip('p1', ['recon/a', 'agent/b'])
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1/zip`)
    expect(init.method).toBe('POST')
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json')
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
    expect(JSON.parse(String(init.body))).toEqual({ ids: ['recon/a', 'agent/b'] })
  })

  test('an error answer throws its contract code, never its body', async () => {
    fetchMock.mockResolvedValue(json(404, { detail: 'not_found' }))
    await expect(openLogContent('p1', 'recon', 's1', { tail: 1 })).rejects.toMatchObject({ status: 404, code: 'not_found' })
    fetchMock.mockResolvedValue(json(500, { detail: 'Traceback /redamon-logs/projects/p1' }))
    await expect(openLogsZip('p1', ['recon/a'])).rejects.toMatchObject({ status: 500, code: ORCHESTRATOR_ERROR })
  })

  test.each(['.', '..', ''])('a stem of %j is refused before any call', async (stem) => {
    await expect(openLogContent('p1', 'recon', stem, { tail: 1 })).rejects.toMatchObject({ status: null, code: 'invalid_id' })
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('deleteLogEntries', () => {
  test('DELETE /logs/projects/{pid}/entries with the ids; the refusals come back as they are', async () => {
    fetchMock.mockResolvedValue(json(200, { deleted: ['recon/a'], refused: [{ id: 'gvm/b', reason: 'log_in_use' }, { id: 'x', reason: 'io_error' }] }))
    expect(await deleteLogEntries('p1', ['recon/a', 'gvm/b', 'x'])).toEqual({
      deleted: ['recon/a'], refused: [{ id: 'gvm/b', reason: 'log_in_use' }, { id: 'x', reason: 'io_error' }],
    })
    const { url, init } = lastCall()
    expect(url).toBe(`${BASE}/logs/projects/p1/entries`)
    expect(init.method).toBe('DELETE')
    expect(JSON.parse(String(init.body))).toEqual({ ids: ['recon/a', 'gvm/b', 'x'] })
    expect((init.headers as Record<string, string>)['X-Orchestrator-Key']).toBe(KEY)
  })

  test.each([
    ['a reason outside the contract', { deleted: [], refused: [{ id: 'a', reason: 'gone fishing' }] }],
    ['deleted not a list of strings', { deleted: [1], refused: [] }],
    ['no refused', { deleted: [] }],
  ])('%s is orchestrator_bad_answer', async (_name, body) => {
    fetchMock.mockResolvedValue(json(200, body))
    await expect(deleteLogEntries('p1', ['a'])).rejects.toMatchObject({ code: BAD_ANSWER })
  })
})

describe('logsErrorResponse', () => {
  test.each([
    [new OrchestratorLogsError(404, 'not_found'), 404, { error: 'Log not found', code: 'not_found' }],
    [new OrchestratorLogsError(400, 'invalid_id'), 400, { error: 'Invalid log id', code: 'invalid_id' }],
    [new OrchestratorLogsError(null, 'invalid_id'), 400, { error: 'Invalid log id', code: 'invalid_id' }],
    [new OrchestratorLogsError(503, 'logs_unavailable'), 503, { error: 'Could not X', code: 'logs_unavailable', upstreamStatus: 503 }],
    [new OrchestratorLogsError(500, ORCHESTRATOR_ERROR), 502, { error: 'Could not X', code: ORCHESTRATOR_ERROR, upstreamStatus: 500 }],
    [new OrchestratorLogsError(200, BAD_ANSWER), 502, { error: 'Could not X', code: BAD_ANSWER, upstreamStatus: 200 }],
  ])('%s answers %i', async (err, status, body) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const res = logsErrorResponse(err, 'Could not X')
    expect([res.status, await res.json()]).toEqual([status, body])
  })

  test('an orchestrator that never answered is the upstream failure: unreachable 503, timeout 504', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const refused = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) })
    const a = logsErrorResponse(refused, 'Could not X')
    expect([a.status, await a.json()]).toEqual([503, { error: 'Could not X', code: 'orchestrator_unreachable', cause: 'ECONNREFUSED' }])
    const b = logsErrorResponse(new DOMException('slow', 'TimeoutError'), 'Could not X')
    expect([b.status, (await b.json()).code]).toEqual([504, 'orchestrator_timeout'])
  })
})
