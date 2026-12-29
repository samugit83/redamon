import type { CorePluginInstall, Prisma } from '@prisma/client'

/**
 * The access of an installed plugin, whichever its type: a Core plugin and a Sandboxed one keep it in
 * the same columns of two tables, so one rule reads and one daily check writes both.
 */
export type InstallKind = 'core' | 'sandboxed'

export const ACCESS_COLUMNS = {
  pluginId: true, source: true, access: true, accessKeyId: true, endDate: true, lastCheckAt: true,
  lastCheckResult: true, latestSeenAt: true, accessEndedAt: true, lockedAt: true,
} as const

export type AccessColumns = Pick<CorePluginInstall, keyof typeof ACCESS_COLUMNS>
export type AccessInstall = AccessColumns & { kind: InstallKind }
/** What a check, a new key or a catalog may change. */
export type AccessChange = Partial<Omit<AccessColumns, 'pluginId' | 'source' | 'access'> & { accessHelp: string | null; restoredAt: Date | null }>
export type InstallTables = Pick<Prisma.TransactionClient, 'corePluginInstall' | 'pluginInstall'>

/** The private plugins installed here, or those of them that came from one of `sources`. */
export async function privateInstalls(db: InstallTables, sources?: string[]): Promise<AccessInstall[]> {
  const where = { access: 'private', ...(sources ? { source: { in: sources } } : {}) }
  const core = await db.corePluginInstall.findMany({ where: { ...where, removedAt: null }, select: ACCESS_COLUMNS })
  const sandboxed = await db.pluginInstall.findMany({ where: { ...where, status: { not: 'available' } }, select: ACCESS_COLUMNS })
  return [...core.map((i) => ({ ...i, kind: 'core' as const })), ...sandboxed.map((i) => ({ ...i, kind: 'sandboxed' as const }))]
}

interface WhichInstalls {
  pluginId?: string
  source?: string
  /** Only while it still uses this key. */
  accessKeyId?: string | null
}

export async function changeAccess(db: InstallTables, kind: InstallKind, where: WhichInstalls, data: AccessChange): Promise<number> {
  const { count } = kind === 'core'
    ? await db.corePluginInstall.updateMany({ where, data })
    : await db.pluginInstall.updateMany({ where, data })
  return count
}

/** Whether any plugin uses the key, one that was removed and may come back included. */
export async function isKeyUsed(db: InstallTables, accessKeyId: string): Promise<boolean> {
  const where = { accessKeyId }
  return (await db.corePluginInstall.count({ where })) + (await db.pluginInstall.count({ where })) > 0
}
