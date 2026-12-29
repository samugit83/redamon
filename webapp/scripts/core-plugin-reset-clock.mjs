/**
 * Forget the latest time GitHub was seen at for the access of private plugins, so that this machine's
 * clock decides again until the next check. For a machine whose clock was corrected backwards.
 *   docker compose exec -T webapp node scripts/core-plugin-reset-clock.mjs [<plugin id>]
 * Without an id, every private plugin. Core and Sandboxed ones alike.
 *
 * It reads no access key and gives no access: the end date on record stays, and the next check
 * records GitHub's time again. Each plugin gets an audit row (source 'system', no actor: the host
 * operator is not an account), written with the change or not at all.
 *
 * Exit codes: 0 done, or nothing to reset; 1 unknown plugin, a table that doesn't exist yet, or failure.
 */
import { pathToFileURL } from 'node:url'
import { PrismaClient } from '@prisma/client'

/** The plugins whose stored time was cleared, or null when no private plugin has that id. */
export async function resetClock(prisma, pluginId = null) {
  return prisma.$transaction(async (tx) => {
    const rows = []
    for (const table of [tx.corePluginInstall, tx.pluginInstall]) {
      const found = await table.findMany({
        where: { access: 'private', ...(pluginId === null ? {} : { pluginId }) },
        select: { pluginId: true, latestSeenAt: true },
        orderBy: { pluginId: 'asc' },
      })
      rows.push(...found.map((row) => ({ ...row, table })))
    }
    if (pluginId !== null && rows.length === 0) return null
    const stored = rows.filter((r) => r.latestSeenAt !== null)
    for (const row of stored) {
      await row.table.update({ where: { pluginId: row.pluginId }, data: { latestSeenAt: null } })
      console.info(`[audit] core_plugin.reset_clock actor=- target=plugin:${row.pluginId} source=system`)
      await tx.auditLog.create({
        data: {
          actorId: null, action: 'core_plugin.reset_clock', targetType: 'plugin', targetId: row.pluginId, source: 'system',
          before: { latestSeenAt: row.latestSeenAt.toISOString() },
        },
      })
    }
    return stored.map((r) => r.pluginId)
  })
}

async function main() {
  const pluginId = process.argv[2] || null
  const prisma = new PrismaClient()
  try {
    const done = await resetClock(prisma, pluginId)
    if (done === null) throw new Error(`no private plugin "${pluginId}" is recorded here`)
    console.log(done.length > 0 ? `Clock reset for ${done.join(', ')}.` : 'Nothing to reset: no time from GitHub is stored.')
    return 0
  } catch (error) {
    console.error(error?.code === 'P2021'
      ? 'ERROR: this database has no table for private plugins yet; start the updated webapp first'
      : `ERROR: the clock was not reset: ${error.message}`)
    return 1
  } finally {
    await prisma.$disconnect()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main())
