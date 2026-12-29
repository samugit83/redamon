/**
 * What "delete its data" reaches: the names in `owns` and nothing beside them, on a graph, an agent,
 * an orchestrator and a database of the test's own.
 *
 * @vitest-environment node
 */
import { beforeEach, expect, it, vi } from 'vitest'

interface Node { labels: string[]; user_id: string | null; project_id: string | null }

const h = vi.hoisted(() => ({
  nodes: [] as { labels: string[]; user_id: string | null; project_id: string | null }[],
  folders: new Set<string>(),
  agentStatus: 200,
  logs: new Set<string>(),
  rows: {} as Record<string, number>,
  sql: [] as string[],
  sqlFails: '',
  /** Nodes that come back after each deletion. */
  revived: [] as { labels: string[]; user_id: string | null; project_id: string | null }[],
  sessions: 0,
  savedWith: [] as string[],
}))

const labelsIn = (query: string) => [...query.matchAll(/n:`(\w+)`/g)].map((m) => m[1])
const record = (values: Record<string, unknown>) => ({ get: (key: string) => values[key] })

vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => {
    h.sessions++
    return {
      close: async () => { h.sessions-- },
      run: async (query: string, p: { userId?: string; projectId?: string; owned?: string[] } = {}) => {
        const [label] = labelsIn(query)
        const all = h.nodes.filter((n) => n.labels.includes(label))
        if (query.includes('RETURN count(n)')) return { records: [record({ nodes: { valueOf: () => all.length } })] }
        if (query.includes('DISTINCT')) {
          const pairs = new Map(all.map((n) => [`${n.user_id} ${n.project_id}`, n]))
          return { records: [...pairs.values()].map((n) => record({ userId: n.user_id, projectId: n.project_id })) }
        }
        // As in Neo4j, nothing equals null.
        const is = (n: Node, key: 'user_id' | 'project_id', given: unknown) =>
          query.includes(`n.${key} IS NULL`) ? n[key] === null : given !== null && n[key] === given
        const mine = all.filter((n) => is(n, 'user_id', p.userId) && is(n, 'project_id', p.projectId))
        if (query.includes('REMOVE')) {
          for (const n of mine.filter((x) => x.labels.some((l) => !p.owned!.includes(l)))) n.labels = n.labels.filter((l) => l !== label)
          return { records: [] }
        }
        const some = mine.slice(0, 2)
        h.nodes = h.nodes.filter((n) => !some.includes(n))
        if (some.length === 0) h.nodes.push(...h.revived.splice(0))
        return { records: [record({ nodes: { valueOf: () => some.length } })] }
      },
    }
  },
}))
vi.mock('@/lib/agentFetch', () => ({
  agentFetch: async (url: string, init: RequestInit) => {
    const query = new URL(url, 'http://agent').searchParams
    expect([init.method, query.get('recursive'), query.get('follow')]).toEqual(['DELETE', 'true', 'false'])
    if (h.agentStatus !== 200) return new Response('{"error": "boom"}', { status: h.agentStatus })
    const gone = h.folders.delete(`${query.get('projectId')}/${query.get('path')}`)
    return gone ? new Response('{}') : new Response(JSON.stringify({ error: `not found: ${query.get('path')}` }), { status: 400 })
  },
}))
vi.mock('@/lib/logs/orchestratorLogs', () => ({
  deletePluginLogGroup: async (projectId: string, group: string) => ({ removed: h.logs.delete(`${projectId}/${group}`) }),
}))
vi.mock('./savedVersions', () => ({
  forgetInSavedVersions: async (labels: string[]) => {
    const had = h.savedWith.filter((l) => labels.includes(l)).length
    h.savedWith = h.savedWith.filter((l) => !labels.includes(l))
    return had
  },
}))
vi.mock('node:fs/promises', () => ({ readFile: async () => SCHEMA }))
vi.mock('@/lib/prisma', async () => {
  const { Prisma } = await import('@prisma/client')
  const text = (strings: TemplateStringsArray, values: unknown[]) => {
    const sql = Prisma.sql(strings, ...(values as never[]))
    expect(sql.values).toEqual([])
    return sql.sql
  }
  const client = {
    project: { findMany: async () => [{ id: 'p1', name: 'One' }, { id: 'p2', name: 'Two' }] },
    $executeRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const sql = text(strings, values)
      if (h.sqlFails && sql.includes(h.sqlFails)) throw new Error('foreign key')
      h.sql.push(sql)
      const table = /DELETE FROM "(\w+)"/.exec(sql)?.[1]
      const rows = table ? h.rows[table] ?? 0 : 1
      if (table) h.rows[table] = 0
      return rows
    },
    $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) =>
      [{ rows: BigInt(h.rows[/FROM "(\w+)"/.exec(text(strings, values))![1]] ?? 0) }],
    $transaction: async (run: (tx: unknown) => unknown) => {
      const [before, sql] = [{ ...h.rows }, [...h.sql]]
      try {
        return await run(client)
      } catch (e) {
        Object.assign(h, { rows: before, sql })
        throw e
      }
    },
  }
  return { default: client }
})

const SCHEMA = `model Project {
  id       String  @id
  /// owner: core-plugin widget
  widgetOn Boolean @default(false) @map("widget_on")
  @@map("projects")
}
/// owner: core-plugin widget
model WidgetRun {
  id String @id
  @@map("widget_runs")
}
/// owner: core-plugin widget
model WidgetPart {
  id String @id
  @@map("widget_parts")
}
`

import { DataDeletionFailed, deleteOwnedData } from './dataDeletion'

const OWNS = {
  models: ['WidgetPart', 'WidgetRun'],
  columnResets: [{ model: 'Project', column: 'widgetOn' }],
  paths: ['workspace/{project}/widget/cache/'],
  graphLabels: ['WidgetNode', 'WidgetEdge'],
  logGroups: ['widget'],
}
const node = (labels: string[], user_id: string | null = 'u1', project_id: string | null = 'p1'): Node => ({ labels, user_id, project_id })

beforeEach(() => {
  Object.assign(h, {
    nodes: [
      node(['WidgetNode']), node(['WidgetNode']), node(['WidgetNode', 'WidgetEdge']), node(['WidgetNode', 'Muted']),
      node(['WidgetNode'], 'u2', 'p2'), node(['WidgetNode'], 'u9', 'deleted-project'),
      node(['Subdomain', 'WidgetNode']), node(['Subdomain']), node(['GadgetNode']),
    ],
    folders: new Set(['p1/widget/cache', 'p1/widget', 'p1/notes', 'p2/notes']),
    logs: new Set(['p1/widget', 'p2/widget', 'p1/recon']),
    rows: { widget_runs: 3, widget_parts: 2, projects: 2 },
    sql: [], sqlFails: '', agentStatus: 200, revived: [], savedWith: ['WidgetNode', 'Subdomain'],
  })
})

it('deletes what the plugin owns in every project, and nothing else', async () => {
  expect(await deleteOwnedData(OWNS)).toEqual({ graphNodes: 6, savedVersions: 1, rows: 5, paths: 1, logGroups: 2 })
  expect(h.savedWith).toEqual(['Subdomain'])
  expect(h.nodes.map((n) => n.labels)).toEqual([['Subdomain'], ['Subdomain'], ['GadgetNode']])
  expect([...h.folders]).toEqual(['p1/widget', 'p1/notes', 'p2/notes'])
  expect([...h.logs]).toEqual(['p1/recon'])
  expect(h.sql).toEqual(['DELETE FROM "widget_parts"', 'DELETE FROM "widget_runs"', 'UPDATE "projects" SET "widget_on" = DEFAULT'])
  expect(h.rows.projects).toBe(2)
  expect(h.sessions).toBe(0)
})

it('finds nothing the second time', async () => {
  await deleteOwnedData(OWNS)
  expect(await deleteOwnedData(OWNS)).toEqual({ graphNodes: 0, savedVersions: 0, rows: 0, paths: 0, logGroups: 0 })
})

it('touches nothing for a plugin that owns nothing', async () => {
  const before = structuredClone({ nodes: h.nodes, rows: h.rows })
  expect(await deleteOwnedData({})).toEqual({ graphNodes: 0, savedVersions: 0, rows: 0, paths: 0, logGroups: 0 })
  expect({ nodes: h.nodes, rows: h.rows }).toEqual(before)
  expect(h.sql).toEqual([])
})

it('stops at the first step that fails, says what it was, and a second run does the rest', async () => {
  h.agentStatus = 503
  await expect(deleteOwnedData(OWNS)).rejects.toMatchObject({ name: 'DataDeletionFailed', left: 'the folder widget/cache of the project One' })
  expect([h.sql, h.logs.size]).toEqual([[], 3])

  h.agentStatus = 200
  h.sqlFails = 'widget_runs'
  await expect(deleteOwnedData(OWNS)).rejects.toMatchObject({ left: 'its tables and settings' })
  // One transaction: the table before it is as it was.
  expect([h.rows.widget_parts, h.logs.size]).toEqual([2, 3])

  h.sqlFails = ''
  expect(await deleteOwnedData(OWNS)).toEqual({ graphNodes: 0, savedVersions: 0, rows: 5, paths: 0, logGroups: 2 })
})

it('reaches a node that names no tenant, and leaves a shared one to the others', async () => {
  h.nodes = [node(['WidgetEdge'], null, null), node(['WidgetNode'], 'u1', null), node(['CVE', 'WidgetNode'], null, null)]
  expect((await deleteOwnedData(OWNS)).graphNodes).toBe(2)
  expect(h.nodes.map((n) => n.labels)).toEqual([['CVE']])
})

it('is not done while anything is left, wherever it is', async () => {
  h.revived = [node(['WidgetNode'], 'u3', 'p3')]
  const failed = await deleteOwnedData(OWNS).catch((e) => e)
  expect(failed).toBeInstanceOf(DataDeletionFailed)
  expect(failed.message).toBe('not everything was deleted: 1 WidgetNode nodes in the graph')
})
