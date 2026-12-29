import { Prisma, type CorePluginInstall } from '@prisma/client'
import { writeAuditTx } from '@/lib/audit'
import { actorFields, type AuditActor } from '@/lib/auditActor'
import { auditedTransaction } from '@/lib/auditForward'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'
import type { CoreRecord } from './entries'
import { isRequested, listStaged, lastOperationOf, newOperationId, readOperationStatus, removeStaged, type OperationStatus } from './operationFiles'
import { CORE_RECORD } from './server.generated'

/**
 * The one operation on a Core plugin that may be under way, from Root's confirmation to its end.
 *
 * The webapp restarts in the middle of it, so nothing here waits: the row says that an operation
 * began, the updater's status file says how it ended, and whoever asks first brings the two together.
 * What is installed is what this webapp was built with (CORE_RECORD); the row follows it.
 */
export type CoreOperation = 'install' | 'update'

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
  archiveSha256: string
  /** The id of the key that signed the catalog. */
  keyId: string
  actorId: string | null
  /** The updater was asked: from here on only its report ends the operation. */
  handedOver: boolean
}

export interface BeginOperation {
  pluginId: string
  operation: CoreOperation
  args: Omit<OperationArgs, 'handedOver'>
  /** Where it comes from, and what reading its catalog said about the access to it. */
  origin: Pick<Prisma.CorePluginInstallUncheckedCreateInput, 'source' | 'access'> & Prisma.CorePluginInstallUncheckedUpdateInput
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
const lock = (tx: Prisma.TransactionClient) => tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`

async function isStuck(row: CorePluginInstall): Promise<boolean> {
  if (preparing.has(row.operationId!)) return false
  const heard = (await readOperationStatus(row.operationId!))?.updatedAt ?? row.operationStartedAt!
  return now().getTime() - heard.getTime() > STUCK_AFTER_MS
}

/** Whether an updater that fell silent had already put the new version in place. */
const hasSwitched = async (row: CorePluginInstall) => (await readOperationStatus(row.operationId!))?.switched

/** The operation under way, or null. Ends the one whose result has arrived. */
export async function liveOperation(): Promise<CorePluginInstall | null> {
  for (const row of await prisma.corePluginInstall.findMany({ where: underWay })) {
    if (!(await settle(row))) return row
  }
  return null
}

/** True once it is over. */
async function settle(row: CorePluginInstall): Promise<boolean> {
  const id = row.operationId!
  const status = await readOperationStatus(id)
  if (status?.state === 'done') await succeed(row)
  else if (status?.state === 'failed') {
    const why = { code: status.code ?? undefined, switched: status.switched }
    await fail(row, status.reason ?? 'the updater gave no reason', why)
  }
  else if (status === null && !preparing.has(id) && !(await isRequested(id))) {
    // The updater can't have it, and the process that was preparing it is gone.
    await fail(row, 'RedAmon restarted before the package was ready')
  } else return false
  return true
}

type RecordedPlugin = CoreRecord['plugins'][number]
const builtIn = (pluginId: string) => CORE_RECORD?.plugins.find((p) => p.id === pluginId)
const recorded = ({ version, archiveSha256, treeSha256, signer }: RecordedPlugin) => ({ version, archiveSha256, treeSha256, signer, runtime: 'core' })

/** What the row says of the package this operation carried, once the webapp that runs was built with it. */
function installedBy(row: CorePluginInstall) {
  const built = builtIn(row.pluginId)
  const args = argsOf(row)
  if (!built || built.archiveSha256 !== args?.archiveSha256) return null
  return { ...recorded(built), installedAt: now(), installedByUserId: args.actorId, removedAt: null }
}

async function succeed(row: CorePluginInstall): Promise<void> {
  const installed = installedBy(row)
  if (!installed) {
    const reason = 'the updater was done, but the webapp that runs was built without it: run ./redamon.sh up'
    return fail(row, reason, { switched: true })
  }
  await prisma.corePluginInstall.updateMany({
    where: { pluginId: row.pluginId, operationId: row.operationId },
    data: { ...installed, ...CLEARED },
  })
  await removeStaged(row.operationId!)
}

interface FailureFacts {
  code?: string
  actor?: AuditActor
  /** It failed after the switch: the plugin is installed, and only something around it is not right. */
  switched?: boolean
}

/**
 * Clears a failed operation. The row of a plugin that was never installed goes with it; one that was
 * switched to stays, because it alone knows where the plugin came from and with which key. A webapp not
 * yet built with that plugin leaves the version to the next one's recordBuilt.
 */
async function fail(row: CorePluginInstall, reason: string, { code, actor, switched }: FailureFacts = {}): Promise<void> {
  const args = argsOf(row)
  const mine = { pluginId: row.pluginId, operationId: row.operationId }
  const installed = switched ? installedBy(row) ?? { installedByUserId: args?.actorId ?? null, removedAt: null } : {}
  await auditedTransaction(prisma, async (tx) => {
    const { count } = row.version === null && !switched
      ? await tx.corePluginInstall.deleteMany({ where: mine })
      : await tx.corePluginInstall.updateMany({ where: mine, data: { ...installed, ...CLEARED } })
    // Nothing was asked of the updater yet: the refusal went to the person, and nothing happened.
    if (count === 0 || !args?.handedOver) return
    await writeAuditTx(tx, {
      ...(actor ? actorFields(actor) : { actorId: null }),
      action: 'core_plugin.failed',
      targetType: 'plugin',
      targetId: row.pluginId,
      after: { operation: row.operation, version: args.version, archiveSha256: args.archiveSha256, reason, ...(code ? { code } : {}), ...(switched ? { installed: true } : {}) },
      source: actor ? 'admin' : 'system',
    })
  })
  if (code !== DOWNGRADE) await removeStaged(row.operationId!)
}

/**
 * Marks the start: from here on no scan and no agent run begins. Whoever calls it either hands the
 * package over or calls cancelOperation. A stuck operation is replaced, which is how it is retried.
 */
export async function beginOperation({ pluginId, operation, args, origin }: BeginOperation): Promise<string> {
  const live = await liveOperation()
  if (live) {
    if (!(await isStuck(live))) throw new CoreOperationBusy()
    await fail(live, STUCK, { switched: await hasSwitched(live) })
  }
  const operationId = newOperationId()
  preparing.add(operationId)
  try {
    await prisma.$transaction(async (tx) => {
      await lock(tx)
      if ((await tx.corePluginInstall.count({ where: underWay })) > 0) throw new CoreOperationBusy()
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
 * Records that the package was handed to the updater, with the audit row of the whole operation, then
 * asks for it: without the row nothing is asked.
 */
export async function handOver(
  { pluginId, operationId, actor, ask }: { pluginId: string; operationId: string; actor: AuditActor; ask: () => Promise<void> },
): Promise<void> {
  await auditedTransaction(prisma, async (tx) => {
    const row = await tx.corePluginInstall.findUnique({ where: { pluginId } })
    if (row?.operationId !== operationId) throw new CoreOperationBusy()
    const args = argsOf(row)!
    await tx.corePluginInstall.update({ where: { pluginId }, data: { operationArgs: json({ ...args, handedOver: true }) } })
    await writeAuditTx(tx, {
      ...actorFields(actor),
      action: row.operation === 'update' ? 'core_plugin.update' : 'core_plugin.install',
      targetType: 'plugin',
      targetId: pluginId,
      before: row.version === null ? undefined : { version: row.version, removed: row.removedAt !== null },
      after: { version: args.version, archiveSha256: args.archiveSha256, keyId: args.keyId, devKey: false, source: row.source, access: row.access },
      source: 'admin',
    })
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
  const row = await liveOperation()
  if (row?.pluginId !== pluginId) return true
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
}

export async function operationView(row: CorePluginInstall): Promise<CoreOperationView> {
  const status = await readOperationStatus(row.operationId!)
  const state = preparing.has(row.operationId!) ? 'preparing' : (await isStuck(row)) ? 'stuck' : status ? 'running' : 'waiting'
  return {
    pluginId: row.pluginId, operation: row.operation!, version: argsOf(row)?.version ?? null,
    startedAt: row.operationStartedAt!, state, step: status?.step ?? null,
  }
}

/** How the last operation on a plugin ended, while the updater still keeps its report. */
export async function lastEnd(pluginId: string): Promise<OperationStatus | null> {
  const last = await lastOperationOf(pluginId)
  return last === null || last.state === 'running' ? null : last
}

/** What the command line installed: this webapp was built with it, and no row says so. */
async function recordBuilt(built: RecordedPlugin): Promise<void> {
  await auditedTransaction(prisma, async (tx) => {
    await lock(tx)
    const row = await tx.corePluginInstall.findUnique({ where: { pluginId: built.id } })
    if (row?.operation) return
    const facts = recorded(built)
    if (row && row.removedAt === null && row.version === facts.version && row.archiveSha256 === facts.archiveSha256
      && row.treeSha256 === facts.treeSha256 && row.signer === facts.signer) return
    // Without a version, the row is that of a person's installation whose end came before this webapp.
    const installedByUserId = row?.version === null ? row.installedByUserId : null
    const data = { ...facts, source: built.source, installedAt: now(), installedByUserId, removedAt: null }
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
  await liveOperation()
  for (const built of CORE_RECORD?.plugins ?? []) await recordBuilt(built)
  await sweepStaged(DOWNGRADE_KEPT_MS)
}
