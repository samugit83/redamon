import { randomUUID } from 'node:crypto'
import type { Prisma } from '@prisma/client'
import prisma from '@/lib/prisma'
import { VaultError } from '@/lib/vault/crypto'
import { openAccessKey, sealAccessKey } from '@/lib/vault/instanceSecret'
import { hasEnded } from './accessState'
import { ACCESS_COLUMNS, changeAccess, isKeyUsed, privateInstalls, type AccessChange, type AccessColumns, type AccessInstall, type InstallKind } from './installs'

/**
 * Where the access keys of private plugins live: one encrypted row per pasted key, used by every
 * install whose repository the key names. The only code that writes or reads `PluginAccessKey`.
 *
 * `readAccessToken` answers the plain token, so its callers are pinned (keyLeaks.test.ts): only the
 * client that sends it to GitHub. The plain token never enters a query.
 */
type Tx = Prisma.TransactionClient

export interface NewAccessKey {
  pluginId: string
  repositories: readonly string[]
  token: string
  endDate: Date
  /** GitHub's clock in the answers that proved the key, when they carried one. */
  seenAt: Date | null
  checkedAt: Date
  createdByUserId: string | null
}

const LOCK = 'plugins:access-keys'
const latest = (a: Date | null, b: Date | null) => (a && b ? (a > b ? a : b) : (a ?? b))

/**
 * Stores a key that was just checked, and moves to it the installs it opens: the plugin it was
 * pasted for, always; another plugin it also names, unless that would end its access sooner.
 * A key no install uses any more is deleted with the change. Answers the plugins that moved.
 */
export async function insertAccessKey(tx: Tx, key: NewAccessKey): Promise<{ accessKeyId: string; pluginIds: string[] }> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
  const id = randomUUID()
  const sources = [...key.repositories]
  await tx.pluginAccessKey.create({
    data: {
      id,
      ...sealAccessKey(key.token, { rowId: id, pastedForPluginId: key.pluginId, sources }),
      pastedForPluginId: key.pluginId,
      sources,
      endDate: key.endDate,
      createdByUserId: key.createdByUserId,
    },
  })

  const moved = (await privateInstalls(tx, sources)).filter((i) =>
    i.pluginId === key.pluginId || i.accessKeyId === null || i.accessEndedAt !== null || i.endDate === null || i.endDate <= key.endDate)
  for (const install of moved) {
    await changeAccess(tx, install.kind, { pluginId: install.pluginId }, {
      accessKeyId: id,
      endDate: key.endDate,
      lastCheckAt: key.checkedAt,
      lastCheckResult: 'ok',
      latestSeenAt: latest(install.latestSeenAt, key.seenAt),
      accessEndedAt: null,
      lockedAt: null,
      ...(hasEnded(install, key.checkedAt) ? { restoredAt: key.checkedAt } : {}),
    })
  }

  const replaced = moved.flatMap((i) => (i.accessKeyId === null ? [] : [i.accessKeyId]))
  const older = await tx.pluginAccessKey.findMany({
    where: { id: { not: id }, OR: [{ id: { in: replaced } }, { pastedForPluginId: key.pluginId }] },
    select: { id: true },
  })
  for (const { id: old } of older) await deleteIfUnused(tx, old)
  return { accessKeyId: id, pluginIds: moved.map((i) => i.pluginId) }
}

/** Forgets the keys of a plugin whose data is deleted, and which of its notices people closed. A key that another install uses stays stored. */
export async function forgetAccessOf(tx: Tx, kind: InstallKind, pluginId: string): Promise<void> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
  const one = { where: { pluginId }, select: { accessKeyId: true } }
  const install = kind === 'core' ? await tx.corePluginInstall.findUnique(one) : await tx.pluginInstall.findUnique(one)
  await changeAccess(tx, kind, { pluginId }, { accessKeyId: null, endDate: null, restoredAt: null })
  await tx.corePluginUserNotice.deleteMany({ where: { pluginId } })
  const own = await tx.pluginAccessKey.findMany({
    where: { OR: [{ id: { in: install?.accessKeyId ? [install.accessKeyId] : [] } }, { pastedForPluginId: pluginId }] },
    select: { id: true },
  })
  for (const { id } of own) await deleteIfUnused(tx, id)
}

async function deleteIfUnused(tx: Tx, id: string): Promise<void> {
  if (await isKeyUsed(tx, id)) return
  await tx.pluginAccessKey.deleteMany({ where: { id } })
}

type Access = Omit<AccessColumns, 'pluginId'>

/**
 * For the commit of a Sandboxed plugin's install or update. `planned` is the access it learned before
 * the files were downloaded, and `before` the plugin as it was then; `write` gets the access that holds
 * now, with the keys locked. The key the plugin had is deleted once nothing uses it.
 */
export async function switchKey<T extends Access>(
  tx: Tx, before: Pick<AccessColumns, 'pluginId' | 'accessKeyId'>, planned: T, write: (access: T) => Promise<void>,
): Promise<void> {
  if (before.accessKeyId === null && planned.accessKeyId === null) return write(planned)
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
  const row = await tx.pluginInstall.findUnique({ where: { pluginId: before.pluginId }, select: ACCESS_COLUMNS })
  const from = row?.accessKeyId ?? null
  const access = planned.accessKeyId === null ? planned : { ...planned, ...(await sincePlanned(tx, before.accessKeyId, row, planned)) }
  await write(access)
  if (from !== null && from !== access.accessKeyId) await deleteIfUnused(tx, from)
}

/** What a pasted key or a daily check changed since `planned` was learned. */
async function sincePlanned(tx: Tx, had: string | null, row: AccessColumns | null, planned: Access): Promise<Partial<Access>> {
  if (row?.source === planned.source && row.accessKeyId !== null) {
    const { pluginId: _, ...now } = row
    const checkedSince = row.accessKeyId === planned.accessKeyId && (row.lastCheckAt?.getTime() ?? 0) > (planned.lastCheckAt?.getTime() ?? 0)
    if (row.accessKeyId !== had || checkedSince) return now
  }
  const keys = await keysFor(planned.source!, tx)
  if (keys.length === 0 || keys.some((k) => k.id === planned.accessKeyId)) return {}
  // Nothing used the planned one yet, so a key pasted after it took its place.
  const [{ id, endDate, refusedAt }] = keys
  return { accessKeyId: id, endDate, accessEndedAt: refusedAt }
}

export interface StoredKey {
  id: string
  endDate: Date
  /** Since when GitHub refuses it for the repository that was asked about. */
  refusedAt: Date | null
}

const refusedIn = (refused: Prisma.JsonValue) => refused as Record<string, string>

/** The stored keys that name this repository, the newest first. */
export async function keysFor(repository: string, db: Pick<Tx, 'pluginAccessKey'> = prisma): Promise<StoredKey[]> {
  const keys = await db.pluginAccessKey.findMany({
    where: { sources: { has: repository } },
    orderBy: { createdAt: 'desc' },
    select: { id: true, endDate: true, refused: true },
  })
  return keys.map(({ id, endDate, refused }) => {
    const since = refusedIn(refused)[repository]
    return { id, endDate, refusedAt: since ? new Date(since) : null }
  })
}

/** Keeps since when GitHub refuses the key for the repository, or that it opens it (null). */
export async function recordRefusal(accessKeyId: string, repository: string, since: Date | null): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
    const key = await tx.pluginAccessKey.findUnique({ where: { id: accessKeyId }, select: { refused: true } })
    if (!key) return
    const { [repository]: known, ...others } = refusedIn(key.refused)
    if ((known === undefined) === (since === null)) return
    await tx.pluginAccessKey.updateMany({
      where: { id: accessKeyId }, data: { refused: since ? { ...others, [repository]: since.toISOString() } : others },
    })
  })
}

/** Every repository that a stored key names. */
export async function repositoriesWithKeys(): Promise<string[]> {
  const keys = await prisma.pluginAccessKey.findMany({ select: { sources: true } })
  return [...new Set(keys.flatMap((k) => k.sources))].sort()
}

/**
 * Records a check on the install it was made for: nothing when a new key took its place meanwhile.
 * With another `accessKeyId` in `data` the install moves to that key, and its old one is deleted if
 * no other install uses it.
 */
export async function recordCheck(
  { kind, pluginId, accessKeyId }: Pick<AccessInstall, 'kind' | 'pluginId' | 'accessKeyId'>,
  data: AccessChange,
): Promise<void> {
  const where = { pluginId, accessKeyId }
  const to = data.accessKeyId
  if (typeof to !== 'string' || accessKeyId === null) {
    await changeAccess(prisma, kind, where, data)
    return
  }
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
    // A paste may have replaced that key since it was read; the next check finds the newer one.
    if ((await tx.pluginAccessKey.count({ where: { id: to } })) === 0) return
    await changeAccess(tx, kind, where, data)
    await deleteIfUnused(tx, accessKeyId)
  })
}

/** The plain token of a stored key, for one repository the key names. Throws a VaultError otherwise. */
export async function readAccessToken({ accessKeyId, repository }: { accessKeyId: string; repository: string }): Promise<string> {
  const row = await prisma.pluginAccessKey.findUnique({ where: { id: accessKeyId } })
  // The row's own list is trusted here because the encryption is bound to it: a widened one won't open.
  if (!row?.sources.includes(repository)) {
    throw new VaultError('vault_row_missing', 'No stored access key opens this repository.')
  }
  return openAccessKey(row, { rowId: accessKeyId, pastedForPluginId: row.pastedForPluginId, sources: row.sources })
}
