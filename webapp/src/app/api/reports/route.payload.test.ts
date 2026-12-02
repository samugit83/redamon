/**
 * GET /api/reports names each row's project and target in one line (REP-1): the scope lists the
 * label is derived from (subdomains, target IPs, batch hosts) are never repeated in every report's
 * row, and the label is the one projectTargetLabel gives the project.
 *
 * @vitest-environment node
 */
import { test, expect, vi, beforeEach } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({ rows: [] as unknown[] }))
vi.mock('@/lib/prisma', () => ({ default: { report: { findMany: async () => h.rows } } }))
vi.mock('@/lib/authz/visibleProjects', () => ({ visibleProjectsWhere: async () => ({}) }))
vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: async (_r: unknown, permission: string) => ({ permission, effective: { userId: 'alice' }, access: null }),
}))

import { GET } from './route'
import { projectTargetLabel } from '@/lib/projectSummary'

const HOSTS = Array.from({ length: 40 }, (_, i) => `host-${i}.batch-${i % 4}.example.com`)
const SUBDOMAINS = Array.from({ length: 40 }, (_, i) => `sub-${i}.example.com`)

const DOMAIN = {
  id: 'p-dom', name: 'Domain', targetDomain: 'example.com', subdomainList: SUBDOMAINS, ipMode: false, targetIps: [],
  domainBatchMode: false, domainBatchHosts: [],
}
const IPS = {
  id: 'p-ip', name: 'Addresses', targetDomain: '', subdomainList: [], ipMode: true, targetIps: ['192.0.2.10', '198.51.100.7'],
  domainBatchMode: false, domainBatchHosts: [],
}
const BATCH = {
  id: 'p-batch', name: 'Batch', targetDomain: '', subdomainList: [], ipMode: false, targetIps: [],
  domainBatchMode: true, domainBatchHosts: HOSTS,
}

const report = (id: string, project: Record<string, unknown>) => ({
  id, projectId: project.id, title: `Report ${id}`, filename: `${id}.html`, fileSize: 10, format: 'html', metrics: {},
  hasNarratives: false, createdAt: new Date('2026-11-30T10:00:00Z'), project,
})

beforeEach(() => {
  h.rows = [
    report('r1', DOMAIN), report('r2', DOMAIN), report('r3', BATCH), report('r4', IPS), report('r5', BATCH), report('r6', BATCH),
  ]
})

test('each row carries its project as id, name and target label only', async () => {
  const res = await GET(new NextRequest('http://localhost/api/reports'))
  expect(res.status).toBe(200)
  const body = await res.json() as Array<{ id: string; projectId: string; project: Record<string, unknown> }>
  expect(body.map((r) => r.id)).toEqual(['r1', 'r2', 'r3', 'r4', 'r5', 'r6'])
  const labels = new Map([[DOMAIN.id, projectTargetLabel(DOMAIN)], [IPS.id, projectTargetLabel(IPS)], [BATCH.id, projectTargetLabel(BATCH)]])
  for (const row of body) {
    expect(Object.keys(row.project).sort()).toEqual(['id', 'name', 'targetLabel'])
    expect(row.project.id).toBe(row.projectId)
    expect(row.project.targetLabel).toBe(labels.get(row.projectId))
  }
  expect(labels.get(DOMAIN.id)).toBe('example.com')
  expect(labels.get(IPS.id)).toBe('2 IP targets')
  expect(labels.get(BATCH.id)).not.toBe('')
})

test('no scope list reaches the answer', async () => {
  const text = await (await GET(new NextRequest('http://localhost/api/reports'))).text()
  for (const host of [...HOSTS, ...SUBDOMAINS, '192.0.2.10', '198.51.100.7']) expect(text).not.toContain(host)
  for (const key of ['subdomainList', 'targetIps', 'domainBatchHosts', 'domainBatchMode', 'ipMode']) expect(text).not.toContain(key)
})

test('the cursor header still names the last row of the page', async () => {
  const res = await GET(new NextRequest('http://localhost/api/reports?limit=5'))
  expect(res.headers.get('X-Next-Cursor')).toBe('r5')
  expect((await res.json()).length).toBe(5)
})
