/**
 * Every project's reports live in one folder, and a
 * project import stored each report under the basename its archive chose. Importing
 * an archive that reuses another project's report name replaced that report's file,
 * and deleting the importer's own copy then unlinked it. An import must never write
 * over, and a delete never remove, a file another report row points to.
 *
 * Real files in a temp folder: fs is not mocked.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeAll, beforeEach } from 'vitest'
import { NextRequest } from 'next/server'
import JSZip from 'jszip'
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

type Row = { id: string; projectId: string; filename: string; filePath: string; [k: string]: unknown }
const h = vi.hoisted(() => ({ reports: [] as Array<Record<string, unknown>>, n: 0 }))

const VICTIM_NAME = 'report_Victim_2026-11-01T10-00-00.html'

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: vi.fn().mockResolvedValue({ userId: 'attacker' }),
  requireProjectAccess: vi.fn().mockResolvedValue(null),
}))
vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
vi.mock('@/lib/prisma', () => {
  const matches = (r: Record<string, unknown>, where: Record<string, unknown>): boolean =>
    Object.entries(where ?? {}).every(([k, v]): boolean => {
      if (k === 'NOT') return !matches(r, v as Record<string, unknown>)
      return r[k] === v
    })
  return {
    default: {
      project: { create: vi.fn().mockResolvedValue({ id: 'p-attacker', name: 'src' }) },
      conversation: { create: vi.fn().mockResolvedValue({ id: 'c-new' }) },
      chatMessage: { createMany: vi.fn() },
      remediation: { createMany: vi.fn() },
      userProjectPreset: { create: vi.fn() },
      report: {
        create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
          const row = { id: `r-${++h.n}`, metrics: null, ...data }
          h.reports.push(row)
          return row
        }),
        findFirst: vi.fn(async ({ where }: { where: Record<string, unknown> }) => h.reports.find(r => matches(r, where)) ?? null),
        findMany: vi.fn(async ({ where }: { where?: Record<string, unknown> } = {}) => h.reports.filter(r => matches(r, where ?? {}))),
        count: vi.fn(async ({ where }: { where?: Record<string, unknown> } = {}) => h.reports.filter(r => matches(r, where ?? {})).length),
        delete: vi.fn(async ({ where }: { where: { id: string } }) => {
          const i = h.reports.findIndex(r => r.id === where.id)
          return h.reports.splice(i, 1)[0]
        }),
      },
    },
  }
})
vi.mock('@/app/api/graph/neo4j', () => ({ getGraphSession: () => ({ close: vi.fn() }) }))
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: vi.fn() }))
vi.mock('@/lib/graphRestore', () => ({
  clearProjectGraph: vi.fn(),
  restoreGraph: vi.fn().mockResolvedValue({ nodes: 0, relationships: 0 }),
}))
vi.mock('@/lib/agentVulnReanchor', async orig => ({
  ...(await orig<typeof import('@/lib/agentVulnReanchor')>()),
  reanchorAgentVulnerabilities: vi.fn().mockResolvedValue({ ok: true, selected: 0, unanchored: 0 }),
}))

let dir: string
let importPOST: (r: NextRequest) => Promise<Response>
let reportGET: (r: NextRequest, c: { params: Promise<{ id: string; reportId: string }> }) => Promise<Response>
let reportDELETE: (r: NextRequest, c: { params: Promise<{ id: string; reportId: string }> }) => Promise<Response>

beforeAll(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'reports-'))
  vi.stubEnv('REPORT_OUTPUT_PATH', dir)
  importPOST = (await import('@/app/api/projects/import/route')).POST as typeof importPOST
  const one = await import('@/app/api/projects/[id]/reports/[reportId]/route')
  reportGET = one.GET as typeof reportGET
  reportDELETE = one.DELETE as typeof reportDELETE
})

async function archiveReusing(name: string): Promise<File> {
  const zip = new JSZip()
  zip.file('manifest.json', JSON.stringify({ version: '1.1.0', projectName: 'src', stats: {} }))
  zip.file('project.json', JSON.stringify({ id: 'oldProject', userId: 'oldOwner', name: 'src', targetDomain: 'example.com' }))
  zip.file('neo4j/nodes.json', '[]')
  zip.file('neo4j/relationships.json', '[]')
  zip.file('reports/reports.json', JSON.stringify([
    { title: 'r', filename: name, fileSize: 11, format: 'html', createdAt: '2026-11-02T00:00:00Z' }]))
  zip.file(`reports/${name}`, '<p>REPLACEMENT</p>')
  return new File([new Uint8Array(await zip.generateAsync({ type: 'nodebuffer' }))], 'export.zip', { type: 'application/zip' })
}

const importReq = (file: File) => {
  const fd = new FormData()
  fd.set('file', file)
  return new NextRequest('http://localhost:3000/api/projects/import', { method: 'POST', body: fd })
}
const one = (projectId: string, reportId: string) => ({ params: Promise.resolve({ id: projectId, reportId }) })

let victim: Row
beforeEach(() => {
  h.reports.length = 0
  const victimPath = path.join(dir, VICTIM_NAME)
  writeFileSync(victimPath, '<p>ORIGINAL</p>')
  victim = { id: 'r-victim', projectId: 'p-victim', filename: VICTIM_NAME, filePath: victimPath, metrics: null }
  h.reports.push(victim)
})

describe("an import never writes over, and a delete never removes, another project's report", () => {
  test("importing an archive that reuses the victim's report name leaves the victim's file as it was", async () => {
    const res = await importPOST(importReq(await archiveReusing(VICTIM_NAME)))
    expect(res.status).toBe(200)
    const mine = h.reports.find(r => r.projectId === 'p-attacker') as Row
    expect(mine).toBeTruthy()
    expect(mine.filePath).not.toBe(victim.filePath)
    expect(readFileSync(victim.filePath, 'utf8')).toBe('<p>ORIGINAL</p>')
  })

  test("deleting the importer's own copy leaves the victim's report readable", async () => {
    await importPOST(importReq(await archiveReusing(VICTIM_NAME)))
    const mine = h.reports.find(r => r.projectId === 'p-attacker') as Row
    const del = await reportDELETE(new NextRequest(`http://x/api/projects/p-attacker/reports/${mine.id}`, { method: 'DELETE' }), one('p-attacker', mine.id))
    expect(del.status).toBeLessThan(300)
    expect(existsSync(victim.filePath)).toBe(true)
    const got = await reportGET(new NextRequest(`http://x/api/projects/p-victim/reports/${victim.id}`), one('p-victim', victim.id))
    expect(got.status).toBe(200)
    expect(await got.text()).toContain('ORIGINAL')
  })

  test("control: the importer's own report is imported and readable", async () => {
    await importPOST(importReq(await archiveReusing(VICTIM_NAME)))
    const mine = h.reports.find(r => r.projectId === 'p-attacker') as Row
    const got = await reportGET(new NextRequest(`http://x/api/projects/p-attacker/reports/${mine.id}`), one('p-attacker', mine.id))
    expect(got.status).toBe(200)
    expect(await got.text()).toContain('REPLACEMENT')
  })
})
