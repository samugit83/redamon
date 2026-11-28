/**
 * The white-box source settings in a project export: the settings travel, the code never does.
 * Export writes kind, sourceRef, excludes and label only (no snapshot id, no editor, no code);
 * import re-validates them with the attach route's parser and stores them with no snapshot.
 *
 * Run: npx vitest run src/lib/projectExport/codeSource.test.ts --no-file-parallelism
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

const h = vi.hoisted(() => ({
  row: null as Record<string, unknown> | null,
  created: [] as Record<string, unknown>[],
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    projectCodeSource: {
      findUnique: vi.fn(async ({ select }: { select: Record<string, boolean> }) => {
        if (!h.row) return null
        return Object.fromEntries(Object.keys(select).map((k) => [k, h.row![k]]))
      }),
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => { h.created.push(data); return data }),
    },
  },
}))
vi.mock('@/lib/agentFetch', () => ({ agentFetch: vi.fn() }))

import { exportCodeSource, importCodeSource } from './codeSource'

beforeEach(() => {
  h.row = null
  h.created = []
})

describe('export', () => {
  test('the settings only: no snapshot id, no editor, no code', async () => {
    h.row = { kind: 'github', sourceRef: { owner: 'acme', repo: 'app', ref: 'v1.2', subpath: 'srv' },
              excludes: ['tests/**'], label: 'acme/app', currentSnapshotId: 'snap1', updatedById: 'u1' }
    const out = await exportCodeSource('p1')
    expect(out).toEqual({ kind: 'github', sourceRef: { owner: 'acme', repo: 'app', ref: 'v1.2', subpath: 'srv' },
                          excludes: ['tests/**'], label: 'acme/app' })
    expect(JSON.stringify(out)).not.toMatch(/snap1|u1/)
  })

  test('a project with no source exports nothing', async () => {
    expect(await exportCodeSource('p1')).toBeNull()
  })
})

describe('import', () => {
  test('a GitHub source is stored with no snapshot, the importer as its editor', async () => {
    const res = await importCodeSource('new', { kind: 'github', sourceRef: { owner: 'acme', repo: 'app', ref: 'main', subpath: '' },
                                                excludes: ['docs/**'], label: 'whatever' }, 'importer')
    expect(res).toEqual({ imported: true })
    expect(h.created).toEqual([{ projectId: 'new', kind: 'github', sourceRef: { owner: 'acme', repo: 'app', ref: 'main', subpath: '' },
                                  excludes: ['docs/**'], label: 'acme/app', currentSnapshotId: null, updatedById: 'importer' }])
  })

  test('a workspace folder is kept as a path inside the new project\'s workspace', async () => {
    expect(await importCodeSource('new', { kind: 'workspace', sourceRef: { path: 'app-src' }, excludes: [] }, 'i')).toEqual({ imported: true })
    expect(h.created[0]).toMatchObject({ kind: 'workspace', sourceRef: { path: 'app-src' }, label: 'workspace:app-src' })
  })

  test('a hand-edited archive is refused field by field, and nothing is stored', async () => {
    for (const bad of [
      { kind: 'workspace', sourceRef: { path: '../../etc' } },
      { kind: 'github', sourceRef: { owner: 'acme', repo: 'a b' } },
      { kind: 'github', sourceRef: { owner: 'acme', repo: 'app', ref: '../x' } },
      { kind: 'workspace', sourceRef: { path: 'x' }, excludes: ['../up/**'] },
      { kind: 'ftp', sourceRef: {} },
      'not an object', null, [],
    ]) {
      const res = await importCodeSource('new', bad, 'i')
      expect(res.imported, JSON.stringify(bad)).toBe(false)
    }
    expect(h.created).toEqual([])
  })
})
