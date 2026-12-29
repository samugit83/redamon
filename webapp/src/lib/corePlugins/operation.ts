import { Prisma, type CorePluginInstall } from '@prisma/client'
import { writeAuditTx } from '@/lib/audit'
import { actorFields, type AuditActor } from '@/lib/auditActor'
import { auditedTransaction } from '@/lib/auditForward'
import { forgetAccessOf } from '@/lib/plugins/access/keyStore'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'
import type { CoreRecord } from './entries'
import { isRequested, listStaged, lastOperationOf, newOperationId, readOperationStatus, removeStaged, type OperationStatus } from './operationFiles'
import { joinOwns, parseOwns, type Owns } from './owns'
import { CORE_RECORD } from './server.generated'

/**
 * The one operation on a Core plugin that may be under way, from Root's confirmation to its end.
 *
 * The webapp restarts in the middle of it, so nothing here waits: the row says that an operation
 * began, the updater's status file says how it ended, and whoever asks first brings the two together.
 * What is installed is what this webapp was built with (CORE_RECORD); the row follows it.
 */
export type CoreOperation = 'install' | 'update' | 'remove' | 'remove_and_delete_data'

/** An operation the updater has said nothing about for this long is shown as failed, and may be replaced. */
export const STUCK_AFTER_MS = 30 * 60_000
/** A refused downgrade stays staged this long: `core-plugin apply --allow-downgrade` can still carry it out. */
const DOWNGRADE_KEPT_MS = 24 * 3_600_000
const DOWNGRADE = 'downgrade'
const STUCK = 'the updater reported nothing for 30 minutes'
const LOCK = 'core-plugins:operation'
const CLEARED = { operation: null, operationId: null, operationStartedAt: null, operationArgs: Prisma.DbNull }

/** Set by this process while it downloads and checks a package. On globalThis, because Next.js loads this module once per bundle. */
const PREPARING = Symbol.for('redamon.core-plugins.preparing')
const shared = globalThis as unknown as Record<symbol, Set<string> | undefined>
const preparing = (shared[PREPARING] ??= new Set<string>())

export interface OperationArgs {
  version: string
  archiveSha256: string | null
  /** The id of the key that signed the catalog; null for a removal, which has none. */
  keyId: string | null
  actorId: string | null
  /** The updater was asked: from here on only its report ends the operation. */
  handedOver: boolean
  /** Deleting the plugin's data began, which nothing undoes: from here on the end is on record. */
  deleting?: boolean
}

export interface BeginOperation {
  pluginId: string
  operation: CoreOperation
  args: Omit<OperationArgs, 'handedOver' | 'deleting'>
  /** Where it comes from, and what reading its catalog said about the access to it. */
  origin: Pick<Prisma.CorePluginInstallUncheckedCreateInput, 'source' | 'access'> & Prisma.CorePluginInstallUncheckedUpdateInput
  /** Operations that may be under way at the same time: RedAmon's own update carries out several at once. */
  beside?: readonly string[]
}

export class CoreOperationBusy extends Error {
  constructor() {
    super('Another Core plugin operation is under way. Wait until it is done.')
    this.name = 'CoreOperationBusy'
  }
}

const argsOf = (row: CorePluginInstall) => row.operationArgs as unknown as OperationArgs | null
const json = (args: OperationArgs) => args as unknown as Prisma.InputJsonValue
const underWay = { operation: { not: null } }
const mine = ({ pluginId, operationId }: CorePluginInstall) => ({ pluginId, operationId })
const isRemoval = ({ operation }: CorePluginInstall) => operation === 'remove' || operation === 'remove_and_delete_data'
const lock = (tx: Prisma.TransactionClient) => tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`

async function isStuck(row: CorePluginInstall): Promise<boolean> {
  if (preparing.has(row.operationId!)) return false
  const heard = (await readOperationStatus(row.operationId!))?.updatedAt ?? row.operationStartedAt!
  return now().getTime() - heard.getTime() > STUCK_AFTER_MS
}

/** Whether an updater that fell silent had already put the new version in place. */
const hasSwitched = async (row: CorePluginInstall) => (await readOperationStatus(row.operationId!))?.switched

/** The operations under way. Ends those whose result has arrived. */
export async function liveOperations(): Promise<CorePluginInstall[]> {
  const live = []
  for (const row of await prisma.corePluginInstall.findMany({ where: underWay })) {
    if (!(await settle(row))) live.push(row)
  }
  return live
}

/** The operation under way, or null. There is one, but for what RedAmon's own update has staged. */
export const liveOperation = async (): Promise<CorePluginInstall | null> => (await liveOperations())[0] ?? null

/**
 * Whether new work has to wait for it: not for one that is only waiting for a person. That is a placed
 * one, which the rest of their `./redamon.sh update` applies, and one without news for 30 minutes,
 * which they retry or give up. Once the plugin's data is being deleted it always has to: the plugin
 * still runs, and what it wrote now would stay when its data is recorded as deleted.
 */
export async function isAtWork(row: CorePluginInstall): Promise<boolean> {
  if (argsOf(row)?.deleting) return true
  return !(await readOperationStatus(row.operationId!))?.placed && !(await isStuck(row))
}

/** True once it is over. */
async function settle(row: CorePluginInstall): Promise<boolean> {
  const id = row.operationId!
  const status = await readOperationStatus(id)
  if (status?.state === 'done') {
    // The webapp that the update builds ends it. This one is about to be replaced.
    if (status.placed && !resultOf(row)) return false
    await succeed(row)
  } else if (status?.state === 'failed') {
    const why = { code: status.code ?? undefined, switched: status.switched }
    await fail(row, status.reason ?? 'the updater gave no reason', why)
  } else if (status === null && !preparing.has(id) && !(await isRequested(id))) {
    // The updater can't have it, and the process that was preparing it is gone.
    await fail(row, 'RedAmon restarted before the package was ready')
  } else return false
  return true
}

type RecordedPlugin = CoreRecord['plugins'][number]
const builtIn = (pluginId: string) => CORE_RECORD?.plugins.find((p) => p.id === pluginId)
/** `row`: the plugin's row so far. What an older version owned stays on the list until it is deleted. */
const recorded = ({ version, archiveSha256, treeSha256, signer, owns }: RecordedPlugin, row: CorePluginInstall | null) => ({
  version, archiveSha256, treeSha256, signer, runtime: 'core',
  owns: joinOwns(row?.dataDeletedAt ? {} : parseOwns(row?.owns), parseOwns(owns)) as Prisma.InputJsonObject,
  removedAt: null, removedByUserId: null, dataDeletedAt: null,
})

/** What the row says of the package this operation carried, once the webapp that runs was built with it. */
function installedBy(row: CorePluginInstall) {
  const built = builtIn(row.pluginId)
  const args = argsOf(row)
  if (!built || built.archiveSha256 !== args?.archiveSha256) return null
  return { ...recorded(built, row), installedAt: now(), installedByUserId: args.actorId }
}

/** The same for a removal: what the row says once the webapp that runs was built without the plugin. */
function removedBy(row: CorePluginInstall) {
  if (builtIn(row.pluginId)) return null
  // Its data is deleted later than its code: the removal stays the first one's.
  return row.removedAt === null ? { removedAt: now(), removedByUserId: argsOf(row)?.actorId ?? null } : {}
}

const resultOf = (row: CorePluginInstall) => (isRemoval(row) ? removedBy(row) : installedBy(row))

async function succeed(row: CorePluginInstall): Promise<void> {
  const facts = resultOf(row)
  if (!facts) {
    const reason = `the updater was done, but the webapp that runs was built ${isRemoval(row) ? 'with' : 'without'} it: run ./redamon.sh up`
    return fail(row, reason, { switched: true })
  }
  const dataDeleted = row.operation === 'remove_and_delete_data'
  await prisma.$transaction(async (tx) => {
    const { count } = await tx.corePluginInstall.updateMany({
      where: mine(row), data: { ...facts, ...(dataDeleted ? { dataDeletedAt: now(), gettingStartedShownAt: null } : {}), ...CLEARED },
    })
    if (count > 0 && dataDeleted) await forgetAccessOf(tx, 'core', row.pluginId)
  })
  await removeStaged(row.operationId!)
}

interface FailureFacts {
  code?: string
  actor?: AuditActor
  /** It failed after the switch: the plugin is installed, or removed, and only something around it is not right. */
  switched?: boolean
}

/** What stays true after the switch. A webapp not yet built that way leaves the rest to the next one's settleCoreOperations. */
function switchedFacts(row: CorePluginInstall) {
  const actorId = argsOf(row)?.actorId ?? null
  if (isRemoval(row)) return removedBy(row) ?? { removedByUserId: actorId }
  return installedBy(row) ?? { installedByUserId: actorId, removedAt: null }
}

/**
 * Clears a failed operation. The row of a plugin that was never installed goes with it; one that was
 * switched to stays, because it alone knows where the plugin came from and with which key.
 */
async function fail(row: CorePluginInstall, reason: string, { code, actor, switched }: FailureFacts = {}): Promise<void> {
  const args = argsOf(row)
  await auditedTransaction(prisma, async (tx) => {
    const { count } = row.version === null && !switched
      ? await tx.corePluginInstall.deleteMany({ where: mine(row) })
      : await tx.corePluginInstall.updateMany({ where: mine(row), data: { ...(switched ? switchedFacts(row) : {}), ...CLEARED } })
    // Nothing was deleted or asked of the updater yet: the refusal went to the person, and nothing happened.
    if (count === 0 || !(args?.handedOver || args?.deleting)) return
    await writeAuditTx(tx, {
      ...(actor ? actorFields(actor) : { actorId: null }),
      action: args.handedOver ? 'core_plugin.failed' : 'core_plugin.data_deletion_failed',
      targetType: 'plugin',
      targetId: row.pluginId,
      after: { operation: row.operation, version: args.version, archiveSha256: args.archiveSha256, reason, ...(code ? { code } : {}), ...(switched ? { [isRemoval(row) ? 'removed' : 'installed']: true } : {}) },
      source: actor?.actorId ? 'admin' : 'system',
    })
  })
  if (code !== DOWNGRADE) await removeStaged(row.operationId!)
}

/**
 * Marks the start: from here on no scan and no agent run begins. Whoever calls it either hands the
 * package over or calls cancelOperation. A stuck operation is replaced, which is how it is retried.
 */
export async function beginOperation({ pluginId, operation, args, origin, beside = [] }: BeginOperation): Promise<string> {
  for (const live of await liveOperations()) {
    if (beside.includes(live.operationId!)) continue
    if (!(await isStuck(live))) throw new CoreOperationBusy()
    await fail(live, STUCK, { switched: await hasSwitched(live) })
  }
  const operationId = newOperationId()
  preparing.add(operationId)
  try {
    await prisma.$transaction(async (tx) => {
      await lock(tx)
      if ((await tx.corePluginInstall.count({ where: { ...underWay, operationId: { notIn: [...beside] } } })) > 0) throw new CoreOperationBusy()
      const started = { operation, operationId, operationStartedAt: now(), operationArgs: json({ ...args, handedOver: false }) }
      await tx.corePluginInstall.upsert({
        where: { pluginId },
        create: { ...(origin as Prisma.CorePluginInstallUncheckedCreateInput), pluginId, ...started },
        update: { ...origin, ...started },
      })
    })
    // An older refused downgrade must not be what a later `apply --allow-downgrade` finds.
    await sweepStaged(0)
  } catch (e) {
    preparing.delete(operationId)
    throw e
  }
  return operationId
}

/**
 * Before RedAmon's own update stages a version for each of `pluginIds`. It keeps the updater from
 * working meanwhile, and carries out everything that is staged. So what waits for one of them is
 * replaced, and what waits for another plugin stays: returns the operations that then stand beside.
 */
export async function makeRoomForUpdate(pluginIds: ReadonlySet<string>): Promise<string[]> {
  const beside = []
  for (const row of await liveOperations()) {
    const { state, placed } = await operationView(row)
    if (state !== 'waiting' && state !== 'stuck' && !placed) throw new CoreOperationBusy()
    if (pluginIds.has(row.pluginId)) await fail(row, "replaced by the version that RedAmon's update needs", { switched: await hasSwitched(row) })
    else beside.push(row.operationId!)
  }
  return beside
}

interface OwnOperation {
  pluginId: string
  operationId: string
  actor: AuditActor
}

/** Marks how far the operation got, with its audit row when `rowOf` gives one: both or neither. */
async function mark(
  { pluginId, operationId, actor }: OwnOperation,
  change: Partial<OperationArgs>,
  rowOf: (row: CorePluginInstall, args: OperationArgs) => { action: string; after: unknown } | null,
): Promise<void> {
  await auditedTransaction(prisma, async (tx) => {
    const row = await tx.corePluginInstall.findUnique({ where: { pluginId } })
    if (row?.operationId !== operationId) throw new CoreOperationBusy()
    const args = argsOf(row)!
    await tx.corePluginInstall.update({ where: { pluginId }, data: { operationArgs: json({ ...args, ...change }) } })
    const entry = rowOf(row, args)
    if (!entry) return
    await writeAuditTx(tx, {
      ...actorFields(actor),
      ...entry,
      targetType: 'plugin',
      targetId: pluginId,
      before: row.version === null ? undefined : { version: row.version, removed: row.removedAt !== null },
      source: actor.actorId ? 'admin' : 'system',
    })
  })
}

/** Records, before anything is deleted, that deleting the plugin's data begins and what that covers. */
export async function recordDeletion({ owns, ...operation }: OwnOperation & { owns: Owns }): Promise<void> {
  await mark(operation, { deleting: true }, () => ({ action: 'core_plugin.remove_and_delete_data', after: { owns } }))
}

/**
 * Records that the package or the removal was handed to the updater, with the audit row of the whole
 * operation, then asks for it: without the row nothing is asked. Deleting the data has its row already.
 */
export async function handOver({ ask, ...operation }: OwnOperation & { ask: () => Promise<void> }): Promise<void> {
  const { operationId } = operation
  await mark(operation, { handedOver: true }, (row, args) => {
    if (row.operation === 'remove_and_delete_data') return null
    if (row.operation === 'remove') return { action: 'core_plugin.remove', after: { dataKept: true } }
    return {
      action: row.operation === 'update' ? 'core_plugin.update' : 'core_plugin.install',
      after: { version: args.version, archiveSha256: args.archiveSha256, keyId: args.keyId, devKey: false, source: row.source, access: row.access },
    }
  })
  await ask()
  preparing.delete(operationId)
}

/** Ends an operation that this process began and could not hand over. */
export async function cancelOperation(pluginId: string, operationId: string, reason: string): Promise<void> {
  try {
    const row = await prisma.corePluginInstall.findUnique({ where: { pluginId } })
    if (row?.operationId === operationId) await fail(row, reason)
  } finally {
    preparing.delete(operationId)
  }
}

/** Gives up an operation the updater never began, or has said nothing about for too long. False when it is at work. */
export async function giveUpOperation(pluginId: string, actor: AuditActor): Promise<boolean> {
  const row = (await liveOperations()).find((r) => r.pluginId === pluginId)
  if (!row) return true
  const state = (await operationView(row)).state
  if (state !== 'waiting' && state !== 'stuck') return false
  await fail(row, 'given up', { actor, switched: await hasSwitched(row) })
  return true
}

export interface CoreOperationView {
  pluginId: string
  operation: string
  version: string | null
  startedAt: Date
  /** `waiting`: staged, and the updater has not begun. `stuck`: no news for 30 minutes, shown as failed. */
  state: 'preparing' | 'waiting' | 'running' | 'stuck'
  /** What the updater is doing, in its words. */
  step: string | null
  /** Put in place by RedAmon's own update, which has yet to build the webapp with it. */
  placed: boolean
}

export async function operationView(row: CorePluginInstall): Promise<CoreOperationView> {
  const status = await readOperationStatus(row.operationId!)
  const state = preparing.has(row.operationId!) ? 'preparing' : (await isStuck(row)) ? 'stuck' : status ? 'running' : 'waiting'
  return {
    pluginId: row.pluginId, operation: row.operation!, version: argsOf(row)?.version ?? null,
    startedAt: row.operationStartedAt!, state, step: status?.step ?? null, placed: status?.placed === true,
  }
}

/** How the last operation on a plugin ended, while the updater still keeps its report. */
export async function lastEnd(pluginId: string): Promise<OperationStatus | null> {
  const last = await lastOperationOf(pluginId)
  return last === null || last.state === 'running' ? null : last
}

export interface OperationNow {
  current: CoreOperationView | null
  /** How the last one ended, when none is under way and the updater still has its report. */
  ended: { operation: string; ok: boolean; reason: string | null; startedAt: Date } | null
  installedVersion: string | null
}

/** For the progress panel, which asks again and again, also of a webapp that has just restarted. */
export async function readOperation(pluginId: string): Promise<OperationNow> {
  const live = (await liveOperations()).find((r) => r.pluginId === pluginId)
  const row = await prisma.corePluginInstall.findUnique({ where: { pluginId }, select: { version: true, removedAt: true } })
  const end = live ? null : await lastEnd(pluginId)
  return {
    current: live ? await operationView(live) : null,
    ended: end && { operation: end.op ?? 'operation', ok: end.state === 'done', reason: end.reason ?? null, startedAt: end.startedAt },
    installedVersion: row?.removedAt === null ? row.version : null,
  }
}

/** What the command line installed: this webapp was built with it, and no row says so. */
async function recordBuilt(built: RecordedPlugin): Promise<void> {
  await auditedTransaction(prisma, async (tx) => {
    await lock(tx)
    const row = await tx.corePluginInstall.findUnique({ where: { pluginId: built.id } })
    if (row?.operation) return
    const facts = recorded(built, row)
    if (row && row.removedAt === null && row.version === facts.version && row.archiveSha256 === facts.archiveSha256
      && row.treeSha256 === facts.treeSha256 && row.signer === facts.signer && row.owns !== null) return
    // Without a version, the row is that of a person's installation whose end came before this webapp.
    const installedByUserId = row?.version === null ? row.installedByUserId : null
    const data = { ...facts, source: built.source, installedAt: now(), installedByUserId }
    await tx.corePluginInstall.upsert({
      where: { pluginId: built.id },
      // A plugin built on this machine has no repository to lose access to. One from a repository this
      // database has never heard of counts as private: without a key it locks, and nothing is taken for free.
      create: { pluginId: built.id, ...data, access: built.source === null ? 'public' : 'private' },
      update: { ...data, ...(built.source === null ? { access: 'public' } : {}) },
    })
    await writeAuditTx(tx, {
      actorId: null,
      action: 'core_plugin.apply',
      targetType: 'plugin',
      targetId: built.id,
      before: row?.version ? { version: row.version, removed: row.removedAt !== null } : undefined,
      after: { version: built.version, archiveSha256: built.archiveSha256, signer: built.signer, devKey: built.signer !== 'core', source: built.source },
      source: 'system',
    })
  })
}

/**
 * What the command line removed: this webapp was built without it, and the updater says it did that.
 * Its word is needed, because images of another edition than the row's are no removal.
 */
async function recordRemoved(row: CorePluginInstall): Promise<void> {
  const last = await lastOperationOf(row.pluginId)
  if (last?.op !== 'remove' || !(last.state === 'done' || last.switched)) return
  if (row.installedAt !== null && last.startedAt < row.installedAt) return
  await auditedTransaction(prisma, async (tx) => {
    await lock(tx)
    const { count } = await tx.corePluginInstall.updateMany({
      where: { pluginId: row.pluginId, removedAt: null, operation: null, version: row.version }, data: { removedAt: now() },
    })
    // One that Root asked for has its audit row since it was handed over.
    if (count === 0 || row.removedByUserId !== null) return
    await writeAuditTx(tx, {
      actorId: null,
      action: 'core_plugin.remove',
      targetType: 'plugin',
      targetId: row.pluginId,
      before: { version: row.version, removed: false },
      after: { dataKept: true },
      source: 'system',
    })
  })
}

/** Deletes what is staged and no operation needs any more, but a downgrade refused less than `keepMs` ago. */
async function sweepStaged(keepMs: number): Promise<void> {
  const live = new Set((await prisma.corePluginInstall.findMany({ where: underWay })).map((r) => r.operationId))
  for (const operationId of await listStaged()) {
    if (live.has(operationId) || preparing.has(operationId)) continue
    const status = await readOperationStatus(operationId)
    if (status?.state === 'running') continue
    if (status?.code === DOWNGRADE && now().getTime() - (status.finishedAt ?? status.updatedAt).getTime() < keepMs) continue
    await removeStaged(operationId)
  }
}

/** A step of reconcile(), so that a restart, the command line and an operation nobody asked about are all recorded. */
export async function settleCoreOperations(): Promise<void> {
  await liveOperations()
  for (const built of CORE_RECORD?.plugins ?? []) await recordBuilt(built)
  const inPlace = await prisma.corePluginInstall.findMany({ where: { version: { not: null }, removedAt: null, operation: null } })
  for (const row of inPlace.filter((r) => !builtIn(r.pluginId))) await recordRemoved(row)
  await sweepStaged(DOWNGRADE_KEPT_MS)
}
