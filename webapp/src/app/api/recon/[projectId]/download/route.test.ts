/**
 * GET and HEAD /api/recon/[projectId]/download read no project row of their own: the access check
 * already found the project (a missing one is its 404), so the request reads `Project` once.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'
import { mkdirSync, rmSync, writeFileSync } from 'fs'
import { join } from 'path'

// The route reads RECON_OUTPUT_PATH when it is imported, so it is set before the imports run.
const h = vi.hoisted(() => {
  const dir = `${process.env.TMPDIR || '/tmp'}/recon-download-test-${process.pid}-${Date.now()}`
  process.env.RECON_OUTPUT_PATH = dir
  return {
    dir,
    projectFindUnique: vi.fn(),
    refuse: false,
    rawData: true,
  }
})

vi.mock('@/lib/prisma', () => ({
  default: { project: { findUnique: (...a: unknown[]) => h.projectFindUnique(...a) } },
}))
vi.mock('@/lib/authz/guards', async (orig) => {
  const real = await orig<typeof import('@/lib/authz/guards')>()
  return {
    ...real,
    requirePermission: async (_req: unknown, permission: string, opts: { projectId: string }) =>
      h.refuse
        ? NextResponse.json({ error: 'Not found' }, { status: 404 })
        : {
            session: { userId: 'reader', role: 'standard' },
            principal: { id: 'reader', role: 'standard' },
            actingAs: null,
            effective: { userId: 'reader' },
            permission,
            access: { project: { id: opts.projectId, userId: 'owner-1' }, level: 'read', toggles: { rawData: h.rawData }, via: 'share' },
          },
  }
})

import { GET, HEAD } from './route'

const WITH_DATA = 'p-with-data'
const RECON = JSON.stringify({ domain: 'example.com', ips: ['192.0.2.10'] })

const call = (handler: typeof GET, projectId: string, method: 'GET' | 'HEAD') =>
  handler(new NextRequest(`http://localhost/api/recon/${projectId}/download`, { method }), { params: Promise.resolve({ projectId }) })

beforeAll(() => {
  mkdirSync(h.dir, { recursive: true })
  writeFileSync(join(h.dir, `recon_${WITH_DATA}.json`), RECON)
})

afterAll(() => {
  rmSync(h.dir, { recursive: true, force: true })
  delete process.env.RECON_OUTPUT_PATH
})

beforeEach(() => {
  h.projectFindUnique.mockReset()
  h.refuse = false
  h.rawData = true
})

describe('recon download reads Project once (the access check), never again', () => {
  test('GET answers the file', async () => {
    const res = await call(GET, WITH_DATA, 'GET')
    expect(res.status).toBe(200)
    expect(await res.text()).toBe(RECON)
    expect(res.headers.get('Content-Disposition')).toBe(`attachment; filename="recon_${WITH_DATA}.json"`)
    expect(h.projectFindUnique).not.toHaveBeenCalled()
  })

  test('HEAD says whether the file exists', async () => {
    expect((await call(HEAD, WITH_DATA, 'HEAD')).status).toBe(200)
    expect((await call(HEAD, 'p-without-data', 'HEAD')).status).toBe(404)
    expect(h.projectFindUnique).not.toHaveBeenCalled()
  })

  test('GET without recon data is the 404 that says to run one', async () => {
    const res = await call(GET, 'p-without-data', 'GET')
    expect(res.status).toBe(404)
    expect((await res.json()).error).toMatch(/Run a reconnaissance first/)
  })

  test('a project the caller cannot see or that does not exist is the access check\'s 404', async () => {
    h.refuse = true
    expect((await call(GET, WITH_DATA, 'GET')).status).toBe(404)
    expect((await call(HEAD, WITH_DATA, 'HEAD')).status).toBe(404)
    expect(h.projectFindUnique).not.toHaveBeenCalled()
  })

  test('a read share without Raw data & files is still refused before the file', async () => {
    h.rawData = false
    expect((await call(GET, WITH_DATA, 'GET')).status).toBe(403)
    expect((await call(HEAD, WITH_DATA, 'HEAD')).status).toBe(403)
  })
})
