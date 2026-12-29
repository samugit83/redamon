import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { Prisma } from '@prisma/client'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { agentFetch } from '@/lib/agentFetch'
import { deletePluginLogGroup } from '@/lib/logs/orchestratorLogs'
import prisma from '@/lib/prisma'
import type { Owns } from './owns'
import { forgetInSavedVersions } from './savedVersions'
import { readMarkers } from './schemaMarkers'

/**
 * Deletes what a Core plugin owns, for "Remove plugin and delete its data". A plugin deletes nothing
 * itself: the core reads the plugin's `owns` list, which owns.ts checked against the core's own
 * schema, and deletes that and nothing else. Its volumes go with its containers, in the updater.
 *
 * Every step can run again. The first that fails stops the rest, so that a second run finds what
 * is left; the counts at the end look at the whole instance, and say what is still there.
 */
export interface DeletedData {
  graphNodes: number
  /** The saved scan versions that held some of its nodes. */
  savedVersions: number
  rows: number
  paths: number
  logGroups: number
}

export class DataDeletionFailed extends Error {
  /** `left`: what is still there, or what the step that failed was deleting. */
  constructor(readonly left: string, cause?: unknown) {
    super(`not everything was deleted: ${left}`, { cause })
    this.name = 'DataDeletionFailed'
  }
}

const BATCH = 5_000

/** The schema this webapp's database was made from. Whose a table or a column is stands only there. */
export const coreSchema = () => readFile(path.join(process.cwd(), 'prisma/schema.prisma'), 'utf8')

const sqlName = (name: string) => Prisma.raw(`"${name.replaceAll('"', '""')}"`)
const count = (value: unknown) => Number(value ?? 0)

async function step<T>(left: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  } catch (e) {
    throw e instanceof DataDeletionFailed ? e : new DataDeletionFailed(left, e)
  }
}

/**
 * The nodes of the plugin's labels, tenant by tenant. The tenants are those the nodes name, so a
 * node left by a deleted project goes too, and one that names no tenant, such as a CVE that all
 * projects share. A node that also carries a label the plugin does not own is somebody else's: it
 * only loses the plugin's.
 */
async function deleteNodes(labels: readonly string[]): Promise<number> {
  const session = getGraphSession()
  let deleted = 0
  try {
    for (const label of labels) {
      const tenants = await session.run(`MATCH (n:\`${label}\`) RETURN DISTINCT n.user_id AS userId, n.project_id AS projectId`)
      for (const tenant of tenants.records) {
        const [userId, projectId] = [tenant.get('userId'), tenant.get('projectId')]
        const scope = { userId, projectId, owned: [...labels, 'Muted'], batch: BATCH }
        // Nothing equals null in Cypher, so a node without the property needs a test of its own.
        const is = (key: string, value: unknown, given: string) => (value === null ? `n.${key} IS NULL` : `n.${key} = ${given}`)
        const mine = `MATCH (n:\`${label}\`) WHERE ${is('user_id', userId, '$userId')} AND ${is('project_id', projectId, '$projectId')}`
        await session.run(`${mine} AND any(l IN labels(n) WHERE NOT l IN $owned) REMOVE n:\`${label}\``, scope)
        for (let some = 1; some > 0;) {
          const gone = await session.run(`${mine} WITH n LIMIT toInteger($batch) DETACH DELETE n RETURN count(*) AS nodes`, scope)
          some = count(gone.records[0]?.get('nodes'))
          deleted += some
        }
      }
    }
  } finally {
    await session.close()
  }
  return deleted
}

async function nodesLeft(labels: readonly string[]): Promise<string[]> {
  const session = getGraphSession()
  try {
    const left: string[] = []
    for (const label of labels) {
      const found = count((await session.run(`MATCH (n:\`${label}\`) RETURN count(n) AS nodes`)).records[0]?.get('nodes'))
      if (found > 0) left.push(`${found} ${label} nodes in the graph`)
    }
    return left
  } finally {
    await session.close()
  }
}

/**
 * One of the plugin's folders in one project's workspace. One that is not there is done. An agent or
 * a sandbox of the project can have put a link there, which must not lead the deletion elsewhere.
 */
async function deletePath(projectId: string, folder: string): Promise<boolean> {
  const query = new URLSearchParams({ projectId, path: folder, recursive: 'true', follow: 'false' })
  const res = await agentFetch(`/workspace?${query}`, { method: 'DELETE' }, { timeoutMs: 60_000 })
  if (res.ok) return true
  const body = (await res.json().catch(() => null)) as { error?: unknown } | null
  if (res.status === 400 && typeof body?.error === 'string' && body.error.startsWith('not found:')) return false
  throw new Error(`the agent answered ${res.status}`)
}

/** All in one transaction: a table that cannot be emptied leaves the others and the settings as they were. */
async function deleteRows({ models = [], columnResets = [] }: Owns): Promise<number> {
  if (models.length + columnResets.length === 0) return 0
  const schema = readMarkers(await coreSchema())
  const table = (model: string) => sqlName(schema.get(model)!.dbName)
  return prisma.$transaction(async (tx) => {
    let rows = 0
    for (const model of models) rows += await tx.$executeRaw`DELETE FROM ${table(model)}`
    for (const { model, column } of columnResets) {
      const name = sqlName(schema.get(model)!.columns.get(column)!.dbName)
      await tx.$executeRaw`UPDATE ${table(model)} SET ${name} = DEFAULT`
    }
    return rows
  }, { timeout: 120_000 })
}

export async function deleteOwnedData(owns: Owns): Promise<DeletedData> {
  const { graphLabels = [], models = [], paths = [], logGroups = [] } = owns
  const done: DeletedData = { graphNodes: 0, savedVersions: 0, rows: 0, paths: 0, logGroups: 0 }
  const projects = await step('nothing was deleted yet', () => prisma.project.findMany({ select: { id: true, name: true } }))

  if (graphLabels.length > 0) done.graphNodes = await step('its nodes in the graph', () => deleteNodes(graphLabels))
  done.savedVersions = await step('its nodes in the saved scan versions', () => forgetInSavedVersions(graphLabels))
  for (const { id, name } of paths.length > 0 ? projects : []) {
    for (const pattern of paths) {
      // owns.ts allows one root, the workspace, whose folders are each one project's.
      const folder = pattern.split('/{project}/')[1].replace(/\/$/, '')
      if (await step(`the folder ${folder} of the project ${name}`, () => deletePath(id, folder))) done.paths++
    }
  }
  done.rows = await step('its tables and settings', () => deleteRows(owns))
  for (const { id, name } of logGroups.length > 0 ? projects : []) {
    for (const group of logGroups) {
      if (await step(`its ${group} logs of the project ${name}`, async () => (await deletePluginLogGroup(id, group)).removed)) done.logGroups++
    }
  }

  const left = await step('its nodes in the graph', () => nodesLeft(graphLabels))
  if (models.length > 0) {
    const schema = readMarkers(await coreSchema())
    for (const model of models) {
      const [found] = await prisma.$queryRaw<{ rows: bigint }[]>`SELECT count(*) AS rows FROM ${sqlName(schema.get(model)!.dbName)}`
      if (count(found.rows) > 0) left.push(`${found.rows} rows of ${model}`)
    }
  }
  if (left.length > 0) throw new DataDeletionFailed(left.join(', '))
  return done
}
