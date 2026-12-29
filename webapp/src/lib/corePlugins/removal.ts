import type { CorePluginInstall } from '@prisma/client'
import prisma from '@/lib/prisma'
import { workRefusal, type WorkRefusal } from './activeWork'
import { coreSchema, deleteOwnedData, type DeletedData } from './dataDeletion'
import { beginOperation, cancelOperation, handOver, recordDeletion } from './operation'
import { writeRequest } from './operationFiles'
import { ownsProblem, ownsStillThere, parseOwns, type Owns } from './owns'
import { ownsOfOthers } from './ownsOfOthers'
import { spendRootProof, type RootProof } from './rootProof'

/**
 * The two ways to take a Core plugin off this RedAmon. **Remove** takes its code, images and
 * containers and keeps every row, node, file, volume and the access key. **Remove and delete its
 * data** first deletes what its `owns` list names. Both are for Root alone, in every state of the
 * plugin's access, and nothing else in RedAmon calls either.
 */
export interface StagedRemoval {
  pluginId: string
  version: string
  operationId: string
  /** Null for a plain removal. Its volumes come later, with its containers. */
  deleted: DeletedData | null
}

export class CoreRemovalRefused extends Error {
  constructor(
    readonly code: 'not_installed' | 'nothing_left' | 'wrong_id' | 'not_its_own' | WorkRefusal['code'],
    message: string,
    readonly work: string[] = [],
  ) {
    super(message)
    this.name = 'CoreRemovalRefused'
  }
}

async function refuseWhileWorkRuns(): Promise<void> {
  const refusal = await workRefusal('Removing', 'removed')
  if (refusal) throw new CoreRemovalRefused(refusal.code, refusal.message, refusal.work)
}

type Installed = CorePluginInstall & { version: string }

async function installed(pluginId: string, deleteData: boolean): Promise<Installed> {
  const row = await prisma.corePluginInstall.findUnique({ where: { pluginId } })
  if (!row?.version) throw new CoreRemovalRefused('not_installed', `No Core plugin named ${pluginId} is installed.`)
  if (row.removedAt !== null && !deleteData) throw new CoreRemovalRefused('not_installed', `${pluginId} was already removed.`)
  if (row.removedAt !== null && row.dataDeletedAt !== null) {
    throw new CoreRemovalRefused('nothing_left', `${pluginId} was already removed, and its data deleted.`)
  }
  return row as Installed
}

export interface RemovableData {
  pluginId: string
  version: string
  /** It was removed before, and only its data is left. */
  removed: boolean
  owns: Owns
}

/** What removeCorePluginAndData would delete, for whoever has to confirm it. */
export async function removableData(pluginId: string): Promise<RemovableData> {
  const row = await installed(pluginId, true)
  return { pluginId, version: row.version, removed: row.removedAt !== null, owns: ownsStillThere(parseOwns(row.owns), await coreSchema()) }
}

export interface RemovalPlan extends RemovableData {
  /** What has to end first, or null. */
  refusal: WorkRefusal | null
}

/** What the two removal dialogs show before Root chooses. */
export async function removalPlan(pluginId: string): Promise<RemovalPlan> {
  const [data, refusal] = await Promise.all([removableData(pluginId), workRefusal('Removing', 'removed')])
  return { ...data, refusal }
}

async function remove(row: Installed, proof: RootProof, owns: Owns | null): Promise<StagedRemoval> {
  const { pluginId, version } = row
  const actor = spendRootProof(proof)
  await refuseWhileWorkRuns()
  const operationId = await beginOperation({
    pluginId,
    operation: owns ? 'remove_and_delete_data' : 'remove',
    args: { version, archiveSha256: row.archiveSha256, keyId: null, actorId: actor.actorId },
    origin: { source: row.source, access: row.access },
  })
  let deleted: DeletedData | null = null
  try {
    // Asked again: what began before the line above is seen here, and nothing begins after it.
    await refuseWhileWorkRuns()
    if (owns) {
      await recordDeletion({ pluginId, operationId, actor, owns })
      deleted = await deleteOwnedData(owns)
    }
    await handOver({ pluginId, operationId, actor, ask: () => writeRequest(operationId, { op: 'remove', id: pluginId, deleteData: owns !== null }) })
  } catch (e) {
    await cancelOperation(pluginId, operationId, e instanceof Error ? e.message : 'the removal could not be handed to the updater')
    throw e
  }
  return { pluginId, version, operationId, deleted }
}

export async function removeCorePlugin({ proof, pluginId }: { proof: RootProof; pluginId: string }): Promise<StagedRemoval> {
  return remove(await installed(pluginId, false), proof, null)
}

/** Also for a plugin that was removed before and kept its data. `typedId`: what the person typed to confirm. */
export async function removeCorePluginAndData(
  { proof, pluginId, typedId }: { proof: RootProof; pluginId: string; typedId: string },
): Promise<StagedRemoval> {
  if (typedId !== pluginId) throw new CoreRemovalRefused('wrong_id', `Type ${pluginId} to confirm. Nothing was deleted.`)
  const row = await installed(pluginId, true)
  const schema = await coreSchema()
  const owns = ownsStillThere(parseOwns(row.owns), schema)
  // Asked at each installation too, but the schema and the other plugins can have changed since.
  const problem = ownsProblem(pluginId, { owns }, schema, await ownsOfOthers(pluginId))
  if (problem) throw new CoreRemovalRefused('not_its_own', `${problem}. Nothing was deleted.`)
  return remove(row, proof, owns)
}
