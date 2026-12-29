import { randomUUID } from 'node:crypto'
import type { Prisma } from '@prisma/client'
import prisma from '@/lib/prisma'
import { VaultError } from '@/lib/vault/crypto'
import { openAccessKey, sealAccessKey } from '@/lib/vault/instanceSecret'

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

  const installs = await tx.corePluginInstall.findMany({ where: { source: { in: sources }, access: 'private', removedAt: null } })
  const moved = installs.filter((i) =>
    i.pluginId === key.pluginId || i.accessKeyId === null || i.accessEndedAt !== null || i.endDate === null || i.endDate <= key.endDate)
  for (const install of moved) {
    await tx.corePluginInstall.update({
      where: { pluginId: install.pluginId },
      data: {
        accessKeyId: id,
        endDate: key.endDate,
        lastCheckAt: key.checkedAt,
        lastCheckResult: 'ok',
        latestSeenAt: latest(install.latestSeenAt, key.seenAt),
        accessEndedAt: null,
        lockedAt: null,
      },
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

/** Forgets the keys of a plugin whose data was deleted. A key that another install uses stays stored. */
export async function forgetKeysOf(tx: Tx, pluginId: string): Promise<void> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
  const install = await tx.corePluginInstall.findUnique({ where: { pluginId }, select: { accessKeyId: true } })
  await tx.corePluginInstall.updateMany({ where: { pluginId }, data: { accessKeyId: null, endDate: null } })
  const own = await tx.pluginAccessKey.findMany({
    where: { OR: [{ id: { in: install?.accessKeyId ? [install.accessKeyId] : [] } }, { pastedForPluginId: pluginId }] },
    select: { id: true },
  })
  for (const { id } of own) await deleteIfUnused(tx, id)
}

async function deleteIfUnused(tx: Tx, id: string): Promise<void> {
  if ((await tx.corePluginInstall.count({ where: { accessKeyId: id } })) > 0) return
  await tx.pluginAccessKey.deleteMany({ where: { id } })
}

/** The other stored keys that name this repository, the newest first. */
export async function otherKeysFor(repository: string, accessKeyId: string): Promise<{ id: string; endDate: Date }[]> {
  return prisma.pluginAccessKey.findMany({
    where: { sources: { has: repository }, id: { not: accessKeyId } },
    orderBy: { createdAt: 'desc' },
    select: { id: true, endDate: true },
  })
}

/**
 * Records a check on the install it was made for: nothing when a new key took its place meanwhile.
 * With another `accessKeyId` in `data` the install moves to that key, and its old one is deleted if
 * no other install uses it.
 */
export async function recordCheck(
  { pluginId, accessKeyId }: { pluginId: string; accessKeyId: string | null },
  data: Prisma.CorePluginInstallUncheckedUpdateManyInput,
): Promise<void> {
  const where = { pluginId, accessKeyId }
  const to = data.accessKeyId
  if (typeof to !== 'string' || accessKeyId === null) {
    await prisma.corePluginInstall.updateMany({ where, data })
    return
  }
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${LOCK}))`
    // A paste may have replaced that key since it was read; the next check finds the newer one.
    if ((await tx.pluginAccessKey.count({ where: { id: to } })) === 0) return
    await tx.corePluginInstall.updateMany({ where, data })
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
