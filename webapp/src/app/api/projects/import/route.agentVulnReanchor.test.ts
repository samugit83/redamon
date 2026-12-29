/**
 * The import re-anchors the agent's findings once the graph is restored: for
 * the new project, under the importer (its owner, the graph
 * tenant). The restore already committed, so a failed or timed-out re-anchor
 * is a warning on a successful import, never a failed one.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { NextRequest } from 'next/server'
import JSZip from 'jszip'

const h = vi.hoisted(() => ({
  order: [] as string[],
  restoreGraph: vi.fn(),
  clearProjectGraph: vi.fn(),
  closeSession: vi.fn(),
  reanchor: vi.fn(),
}))

vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: vi.fn().mockResolvedValue({ userId: 'importer' }),
}))
vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
vi.mock('@/lib/prisma', () => ({
  default: {
    project: { create: vi.fn().mockResolvedValue({ id: 'newProject', name: 'src' }) },
    conversation: { create: vi.fn() },
    chatMessage: { createMany: vi.fn() },
    remediation: { createMany: vi.fn() },
    report: { create: vi.fn() },
    userProjectPreset: { create: vi.fn() },
  },
}))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({ close: (...a: unknown[]) => { h.order.push('close'); return h.closeSession(...a) } }),
}))
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: vi.fn() }))
vi.mock('@/lib/graphRestore', () => ({
  clearProjectGraph: (...a: unknown[]) => h.clearProjectGraph(...a),
  restoreGraph: (...a: unknown[]) => { h.order.push('restore'); return h.restoreGraph(...a) },
}))
vi.mock('@/lib/agentVulnReanchor', async orig => ({
  ...(await orig<typeof import('@/lib/agentVulnReanchor')>()),
  reanchorAgentVulnerabilities: (...a: unknown[]) => { h.order.push('reanchor'); return h.reanchor(...a) },
}))

import { POST } from './route'
import { REANCHOR_FAILED_WARNING } from '@/lib/agentVulnReanchor'

async function bundle(nodes: unknown[] | null): Promise<File> {
  const zip = new JSZip()
  zip.file('manifest.json', JSON.stringify({ version: '1.1.0', projectName: 'src', stats: {} }))
  zip.file('project.json', JSON.stringify({ id: 'oldProject', userId: 'oldOwner', name: 'src', targetDomain: 'example.test' }))
  if (nodes) {
    zip.file('neo4j/nodes.json', JSON.stringify(nodes))
    zip.file('neo4j/relationships.json', JSON.stringify([
      { startExportId: 'n1', endExportId: 'n2', type: 'HAS_VULNERABILITY', properties: {} }]))
  }
  const buf = new Uint8Array(await zip.generateAsync({ type: 'nodebuffer' }))
  return new File([buf], 'export.zip', { type: 'application/zip' })
}

const NODES = [
  { labels: ['BaseURL'], properties: { url: 'https://app.example.test' }, _exportId: 'n1' },
  { labels: ['Vulnerability'], properties: { id: 'agent-1', source: 'agent' }, _exportId: 'n2' },
]

const req = (file: File) => {
  const fd = new FormData()
  fd.set('file', file)
  return new NextRequest('http://localhost:3000/api/projects/import', { method: 'POST', body: fd })
}

beforeEach(() => {
  vi.clearAllMocks()
  h.order = []
  h.restoreGraph.mockResolvedValue({ nodes: 2, relationships: 1 })
  h.reanchor.mockResolvedValue({ ok: true, selected: 1, unanchored: 0 })
})

describe('import — the agent findings are re-anchored', () => {
  test('after the restore, for the new project and its owner; the agent findings are restored like any node', async () => {
    const res = await POST(req(await bundle(NODES)))
    expect(res.status).toBe(200)
    expect(h.order).toEqual(['restore', 'close', 'reanchor'])
    expect(h.reanchor).toHaveBeenCalledWith('newProject', 'importer')
    const [, nodes] = h.restoreGraph.mock.calls[0]
    expect(nodes.map((n: { _exportId: string }) => n._exportId)).toEqual(['n1', 'n2'])
    expect((await res.json()).warnings).not.toContain(REANCHOR_FAILED_WARNING)
  })

  test('a re-anchor failure or timeout is a warning on a successful import', async () => {
    for (const code of ['reanchor_failed', 'timeout']) {
      h.reanchor.mockResolvedValueOnce({ ok: false, code })
      const res = await POST(req(await bundle(NODES)))
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.success).toBe(true)
      expect(body.stats.neo4jNodes).toBe(2)
      expect(body.warnings).toContain(REANCHOR_FAILED_WARNING)
    }
  })

  test('a bundle with no graph calls nothing', async () => {
    for (const nodes of [null, []]) {
      const res = await POST(req(await bundle(nodes)))
      expect(res.status).toBe(200)
    }
    expect(h.reanchor).not.toHaveBeenCalled()
  })

  test('a restore that throws fails the import before any re-anchor', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    h.restoreGraph.mockRejectedValue(new Error('apoc exploded'))
    const res = await POST(req(await bundle(NODES)))
    expect(res.status).toBe(500)
    expect(h.reanchor).not.toHaveBeenCalled()
  })
})
