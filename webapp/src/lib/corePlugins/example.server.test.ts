/**
 * The example Core plugin's server part, whole: its MCP tools and its report section over its
 * orchestrator routes, and its own API routes.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const h = vi.hoisted(() => ({ permission: vi.fn(), available: vi.fn(), start: vi.fn(), stop: vi.fn(), read: vi.fn(), call: vi.fn() }))
vi.mock('@/lib/prisma', () => ({ default: {} }))
vi.mock('@/lib/authz/guards', () => ({ requirePermission: h.permission }))
vi.mock('@/lib/coreHooks/features', () => ({ coreFeatureAvailable: h.available }))
vi.mock('@/lib/coreHooks/orchestrator', () => ({
  startPluginJob: h.start, stopPluginJob: h.stop, readPluginJob: h.read, callPluginRoute: h.call,
}))

import webapp from '@core-plugin-example/index'
import register from '@core-plugin-example/server'
import * as job from '@core-plugin-example/app/api/example-core-plugin/[projectId]/job/route'
import * as stop from '@core-plugin-example/app/api/example-core-plugin/[projectId]/job/stop/route'
import { registerCorePlugins } from './runtime'
import { registerServerPlugins } from './serverRuntime'

const ID = 'example-core-plugin'
const screens = registerCorePlugins([{ id: ID, register: webapp }], [{ id: ID, version: '1.0.0', displayName: 'Example Core plugin' }])
const registry = registerServerPlugins([{ id: ID, register }], screens)
const JOB = { pluginId: ID, kind: 'example_job', projectId: 'p1' }
const json = (body: unknown, status = 200) => NextResponse.json(body, { status })
const context = { params: Promise.resolve({ projectId: 'p1' }) }
const request = (body?: object) => new NextRequest('http://localhost/api/x', { method: 'POST', body: JSON.stringify(body ?? {}) })

beforeEach(() => {
  h.permission.mockResolvedValue({ effective: { userId: 'bob' } })
  h.available.mockResolvedValue(true)
  for (const call of [h.start, h.stop, h.read]) call.mockResolvedValue(json({ status: 'running' }))
})
afterEach(() => vi.resetAllMocks())

test('it is taken whole', () => {
  expect(registry.refused).toEqual([])
  expect(registry.mcpTools.map((t) => [t.name, t.effect, t.pluginId])).toEqual([
    ['example_status', 'read', ID], ['example_write_note', 'write', ID], ['example_clear_note', 'destructive', ID],
  ])
})

test('its tools and its report section keep, show and clear a note', async () => {
  const call = { projectId: 'p1', userId: 'owner', actorId: 'bob' }
  const [status, write, clear] = registry.mcpTools
  expect(await status.run({}, call)).toEqual({ installed: true, projectId: 'p1', job: 'running' })
  h.call.mockResolvedValue(json({ text: '<b>hi</b>' }))
  expect(await write.run({ text: '<b>hi</b>' }, call)).toEqual({ written: true, by: 'bob' })
  expect(h.call).toHaveBeenLastCalledWith(ID, 'PUT', '/notes/p1', { text: '<b>hi</b>' })
  const [section] = registry.reportSections
  expect(await section.render({ projectId: 'p1', userId: 'owner' })).toBe('<p>&#60;b&#62;hi&#60;/b&#62;</p>')
  expect(await clear.run({}, call)).toEqual({ cleared: true })
  h.call.mockResolvedValue(json({ text: null }))
  expect(await section.render({ projectId: 'p1', userId: 'owner' })).toBeNull()
})

test('its routes start, read and stop its job for the person that may', async () => {
  expect((await job.POST(request({ text: 'hi', seconds: 2 }), context)).status).toBe(200)
  expect(h.start).toHaveBeenCalledWith(JOB, 'bob', { text: 'hi', seconds: 2 })
  await job.GET(request(), context)
  await stop.POST(request(), context)
  expect([h.read.mock.calls, h.stop.mock.calls]).toEqual([[[JOB]], [[JOB]]])
  expect(h.permission.mock.calls.map(([, permission]) => permission)).toEqual(['recon:scan', 'recon:read', 'recon:scan'])
})

test('nothing starts without the permission or the feature', async () => {
  h.available.mockResolvedValue(false)
  expect((await job.POST(request(), context)).status).toBe(403)
  h.permission.mockResolvedValue(json({}, 404))
  for (const call of [job.POST, job.GET, stop.POST]) expect((await call(request(), context)).status).toBe(404)
  expect([h.start, h.stop, h.read].some((c) => c.mock.calls.length)).toBe(false)
})
