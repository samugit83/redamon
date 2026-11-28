/**
 * The white-box switch (WHITE_BOX_ENABLED) off: nothing of the feature runs.
 *   - only the named files read the three white-box tables (ProjectCodeSource, CodeSnapshot,
 *     AgentSessionMode), so a new reader joins this list with what it does when the switch is off;
 *   - every write route (attach, refresh, rebuild, a session's switch) answers 404
 *     `white_box_disabled` before it reads the session or the database;
 *   - the agent's per-run check answers black-box without reading a mode row, so every session runs
 *     black-box (the agent's own switch withdraws the tools as well: tests/test_code_intel_gate.py);
 *   - the status reads still answer, with `enabled: false`, which hides the drawer chip and the tab's
 *     form; DELETE still removes an attached source, so code can be taken away while the switch is off.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { NextRequest } from 'next/server'

const reads = vi.hoisted(() => ({ count: 0 }))
vi.mock('@/lib/prisma', () => {
  const touch = new Proxy({}, { get: () => { reads.count += 1; throw new Error('the database was read with the switch off') } })
  return { default: new Proxy({}, { get: () => touch }) }
})
vi.mock('@/lib/authz/guards', () => ({
  requirePermission: vi.fn(async () => { reads.count += 1; throw new Error('a guard ran with the switch off') }),
  requireAlso: vi.fn(), requireLevel: vi.fn(),
}))
vi.mock('@/lib/session', async (orig) => ({ ...(await orig<typeof import('@/lib/session')>()), isInternalRequest: () => true }))

const SRC = path.resolve(__dirname, '../..')
const TABLES = /\b(projectCodeSource|codeSnapshot|agentSessionMode)\b/

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name)
    return statSync(full).isDirectory() ? files(full) : /\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name) ? [full] : []
  })
}

beforeEach(() => {
  reads.count = 0
  vi.stubEnv('WHITE_BOX_ENABLED', 'false')
})
afterEach(() => vi.unstubAllEnvs())

describe('WHITE_BOX_ENABLED=false', () => {
  test('only the named files read the white-box tables', () => {
    const readers = files(SRC).filter((f) => TABLES.test(readFileSync(f, 'utf8'))).map((f) => path.relative(SRC, f)).sort()
    expect(readers).toEqual([
      'app/api/internal/agent/testing-mode/route.ts',          // off: black_box before any read
      'app/api/projects/[id]/agent-sessions/[sid]/testing-mode/route.ts', // off: PUT 404; GET enabled:false
      'app/api/projects/[id]/source-code/brief/route.ts',      // off: POST 404; GET reads an existing brief at R*
      'app/api/projects/[id]/source-code/refresh/route.ts',    // off: 404
      'app/api/projects/[id]/source-code/route.ts',            // off: PUT 404; GET enabled:false; DELETE removes
      'lib/projectExport/codeSource.ts',                       // export/import: the settings row only, never a snapshot, either way
      'lib/sourceCode/server.ts',                              // the helpers those routes call
    ])
  })

  test('every write route answers 404 before reading anything', async () => {
    const id = { params: Promise.resolve({ id: 'P1' }) }
    const req = (url: string, method: string, body: unknown = {}) =>
      new NextRequest(`http://localhost${url}`, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    const { PUT: attach } = await import('@/app/api/projects/[id]/source-code/route')
    const { POST: refresh } = await import('@/app/api/projects/[id]/source-code/refresh/route')
    const { POST: rebuild } = await import('@/app/api/projects/[id]/source-code/brief/route')
    const { PUT: switchSession } = await import('@/app/api/projects/[id]/agent-sessions/[sid]/testing-mode/route')
    const answers = [
      await attach(req('/api/projects/P1/source-code', 'PUT', { kind: 'workspace', path: 'x' }), id),
      await refresh(req('/api/projects/P1/source-code/refresh', 'POST'), id),
      await rebuild(req('/api/projects/P1/source-code/brief', 'POST'), id),
      await switchSession(req('/api/projects/P1/agent-sessions/s1/testing-mode', 'PUT', { mode: 'white_box' }),
        { params: Promise.resolve({ id: 'P1', sid: 's1' }) }),
    ]
    for (const res of answers) {
      expect(res.status).toBe(404)
      expect((await res.json()).code).toBe('white_box_disabled')
    }
    expect(reads.count).toBe(0)
  })

  test("the agent's per-run check answers black-box without reading a mode row", async () => {
    const { POST } = await import('@/app/api/internal/agent/testing-mode/route')
    const res = await POST(new NextRequest('http://localhost/api/internal/agent/testing-mode', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: 'alice', projectId: 'P1', sessionId: 'sess-1' }),
    }))
    expect(await res.json()).toEqual({ mode: 'black_box' })
    expect(reads.count).toBe(0)
  })
})
