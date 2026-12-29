/**
 * A saved scan version after a plugin's data was deleted: it brings none of the plugin's nodes back.
 *
 * @vitest-environment node
 */
import { beforeEach, expect, it, vi } from 'vitest'

interface Row { id: string; snapshot: Uint8Array | null; nodeCount: number; linkCount: number; summary: unknown }
const h = vi.hoisted(() => ({ rows: [] as Row[], deletedMeanwhile: '' }))
vi.mock('@/lib/prisma', () => ({
  default: {
    scanVersion: {
      findMany: async () => h.rows.filter((r) => r.snapshot).map(({ id }) => ({ id })),
      findUnique: async ({ where }: { where: { id: string } }) => h.rows.find((r) => r.id === where.id && r.id !== h.deletedMeanwhile) ?? null,
      updateMany: async ({ where, data }: { where: { id: string }; data: Partial<Row> }) => { Object.assign(h.rows.find((r) => r.id === where.id)!, data) },
    },
  },
}))
vi.mock('@/app/api/graph/neo4j', () => ({ getGraphSession: () => { throw new Error('the live graph is not asked') } }))

import { deserializeSnapshot, serializeSnapshot, type SnapshotPayload } from '@/lib/scanSnapshot'
import { forgetInSavedVersions, withoutLabels } from './savedVersions'

const node = (id: string, ...labels: string[]) => ({ _exportId: id, labels, properties: { name: id } })
const edge = (a: string, b: string) => ({ startExportId: a, endExportId: b, type: 'HAS', properties: {} })
const link = (from: string | null, to: string | null) =>
  ({ startExportId: from, endExportId: to, type: 'KNOWN', refLabel: 'CVE' as const, refKey: 'CVE-2020-0001', properties: {} })
const SAVED: SnapshotPayload = {
  nodes: [node('d', 'Domain'), node('w', 'Widget'), node('m', 'Muted', 'Widget'), node('both', 'Widget', 'Subdomain')],
  relationships: [edge('d', 'w'), edge('d', 'both'), edge('m', 'd')],
  referenceLinks: [link('w', null), link(null, 'both')],
}
const row = (id: string, saved: SnapshotPayload | null): Row =>
  ({ id, snapshot: saved && new Uint8Array(serializeSnapshot(saved)), nodeCount: 99, linkCount: 99, summary: {} })

beforeEach(() => { h.rows = []; h.deletedMeanwhile = '' })

it("takes out the plugin's nodes with what was tied to them, and leaves a node it shares", () => {
  expect(withoutLabels(SAVED, new Set(['Widget']))).toEqual({
    nodes: [node('d', 'Domain'), node('both', 'Subdomain')],
    relationships: [edge('d', 'both')],
    referenceLinks: [link(null, 'both')],
  })
  expect(withoutLabels(SAVED, new Set(['Gadget']))).toBeNull()
})

it('rewrites only the versions that had some, with their counts', async () => {
  const other = { nodes: [node('d', 'Domain')], relationships: [] }
  h.rows = [row('live', null), row('old', SAVED), row('other', other), row('gone', SAVED)]
  h.deletedMeanwhile = 'gone'
  const before = h.rows[2].snapshot
  expect(await forgetInSavedVersions(['Widget'])).toBe(1)
  expect(deserializeSnapshot(h.rows[1].snapshot!).nodes.map((n) => n.labels)).toEqual([['Domain'], ['Subdomain']])
  expect(h.rows[1]).toMatchObject({ nodeCount: 2, linkCount: 1, summary: { Domain: 1, Subdomain: 1 } })
  expect([h.rows[2].snapshot, h.rows[2].nodeCount]).toEqual([before, 99])
  expect(await forgetInSavedVersions(['Widget'])).toBe(0)
  expect(await forgetInSavedVersions([])).toBe(0)
})
