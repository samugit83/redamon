/**
 * How a Core plugin's webapp part reaches its orchestrator part: a job starts under the checks of
 * the core's own scans, and nothing but a plugin's own addresses is reached.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { NextResponse } from 'next/server'

const h = vi.hoisted(() => ({
  project: vi.fn(), activating: vi.fn(), engagement: vi.fn(), operation: vi.fn(), writer: vi.fn(), lock: vi.fn(), fields: vi.fn(),
}))
vi.mock('@/lib/prisma', () => ({ default: { project: { findUnique: h.project } } }))
vi.mock('@/lib/activationLock', () => ({ assertGraphNotActivating: h.activating }))
vi.mock('@/lib/engagementGate', () => ({ assertEngagementStartable: h.engagement }))
vi.mock('./maintenance', () => ({ coreOperationResponse: h.operation, coreOperationRefusal: vi.fn(async () => null) }))
vi.mock('@/lib/authz/projectWriters', () => ({ secondWriterResponse: h.writer, secondWriterRefusal: vi.fn(async () => null) }))
vi.mock('@/lib/projectGraphLock', () => ({ withGraphStartLock: h.lock }))
vi.mock('@/lib/scanJobCredential', () => ({ scanStartFields: h.fields }))

import { callPluginRoute, readPluginJob, startPluginJob, stopPluginJob } from '@/lib/coreHooks/orchestrator'

const JOB = { pluginId: 'demo', kind: 'demo_job', projectId: 'p1' }
const fetched = vi.fn()
const answers = (body: unknown, status = 200) => fetched.mockResolvedValue(new Response(JSON.stringify(body), { status }))

beforeEach(() => {
  vi.stubGlobal('fetch', fetched)
  h.project.mockResolvedValue({ userId: 'owner' })
  h.fields.mockResolvedValue({ job_credential: 'signed', actor_user_id: 'bob' })
  h.lock.mockImplementation(async (_project: string, start: () => Promise<unknown>) => ({ acquired: true, value: await start() }))
  for (const check of [h.activating, h.engagement, h.operation, h.writer]) check.mockResolvedValue(null)
  answers({ status: 'running' })
})
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.clearAllMocks() })

describe('a job', () => {
  test('starts as the owner’s, for the person who asks', async () => {
    const answer = await startPluginJob(JOB, 'bob', { text: 'hi', user_id: 'mallory' })
    expect([answer.status, await answer.json()]).toEqual([200, { status: 'running' }])
    const [url, init] = fetched.mock.calls[0]
    expect(url).toMatch(/\/core-plugins\/demo\/jobs\/demo_job\/p1\/start$/)
    expect(init.headers['X-Orchestrator-Key']).toBeTruthy()
    expect(JSON.parse(init.body)).toEqual({
      user_id: 'owner', params: { text: 'hi', user_id: 'mallory' }, job_credential: 'signed', actor_user_id: 'bob',
    })
    expect(h.fields).toHaveBeenCalledWith('p1', 'owner', 'bob')
    expect(h.writer).toHaveBeenCalledWith({ projectId: 'p1', personId: 'bob', ownerId: 'owner' })
  })

  test.each([
    ['a Core operation', h.operation], ['another person writing the project', h.writer],
    ['a version being activated', h.activating], ['the engagement', h.engagement],
  ])('is refused by %s, before anything is spent or asked', async (_what, check) => {
    check.mockResolvedValue(NextResponse.json({ error: 'no' }, { status: 409 }))
    expect((await startPluginJob(JOB, 'bob')).status).toBe(409)
    expect(h.fields).not.toHaveBeenCalled()
    expect(fetched).not.toHaveBeenCalled()
  })

  test('is refused while the project’s graph is held, and for a project that is not there', async () => {
    h.lock.mockResolvedValue({ acquired: false, heldBy: 'activation' })
    expect((await startPluginJob(JOB, 'bob')).status).toBe(409)
    h.project.mockResolvedValue(null)
    expect((await startPluginJob(JOB, 'bob')).status).toBe(404)
    expect(fetched).not.toHaveBeenCalled()
  })

  test('says why the orchestrator refused, in a text', async () => {
    answers({ detail: { detail: 'Not enough memory', limit: { kind: 'memory' } } }, 409)
    const answer = await startPluginJob(JOB, 'bob')
    expect(answer.status).toBe(409)
    expect(typeof (await answer.json()).error).toBe('string')
  })

  test('is stopped and read without any of those checks', async () => {
    for (const check of [h.activating, h.engagement, h.operation, h.writer]) check.mockResolvedValue(NextResponse.json({}, { status: 409 }))
    expect((await stopPluginJob(JOB)).status).toBe(200)
    answers({ status: 'idle' })
    expect(await (await readPluginJob(JOB)).json()).toEqual({ status: 'idle' })
    expect(fetched.mock.calls.map(([url, init]) => [new URL(url).pathname, init.method])).toEqual([
      ['/core-plugins/demo/jobs/demo_job/p1/stop', 'POST'], ['/core-plugins/demo/jobs/demo_job/p1/status', 'GET'],
    ])
  })

  test.each([startPluginJob, stopPluginJob, readPluginJob])('says that the orchestrator cannot be reached', async (call) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    fetched.mockRejectedValue(Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }))
    expect((await call(JOB, 'bob')).status).toBe(503)
  })
})

describe('a route', () => {
  test('is called at the plugin’s own address, with JSON', async () => {
    answers({ text: 'hi' }, 201)
    const answer = await callPluginRoute('demo', 'PUT', '/notes/p1?deep=1', { text: 'hi' })
    expect([answer.status, await answer.json()]).toEqual([201, { text: 'hi' }])
    const [url, init] = fetched.mock.calls[0]
    expect(url).toMatch(/\/core-plugins\/demo\/notes\/p1\?deep=1$/)
    expect([init.method, init.body]).toEqual(['PUT', '{"text":"hi"}'])
  })

  test.each([
    '/jobs/demo_job/p1/start', '/jobs', '/x/../jobs/demo_job/p1/start', '/%6aobs/demo_job/p1/start', '//jobs/demo_job/p1/start',
    '/../other/notes', '/../../recon/p1/start', '/%2e%2e/%2e%2e/recon/p1/start', 'notes', '', '/', '/\\..\\..\\recon',
  ])('is no way to a job or to another address: %s', async (path) => {
    await expect(callPluginRoute('demo', 'POST', path)).rejects.toThrow()
    expect(fetched).not.toHaveBeenCalled()
  })

  test.each([['..', '/recon/p1/start'], ['.', '/demo/jobs/demo_job/p1/start'], ['demo/jobs', '/demo_job/p1/start']])(
    'is of a plugin: %s', async (id, path) => {
      await expect(callPluginRoute(id, 'POST', path)).rejects.toThrow('that is no plugin id')
      expect(fetched).not.toHaveBeenCalled()
    })
})
