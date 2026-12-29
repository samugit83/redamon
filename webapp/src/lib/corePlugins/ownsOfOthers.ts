import prisma from '@/lib/prisma'
import { parseOwns, type Owns } from './owns'

/** What every other Core plugin owns, one that was removed and kept its data included. */
export async function ownsOfOthers(pluginId: string): Promise<Record<string, Owns>> {
  const rows = await prisma.corePluginInstall.findMany({
    where: { pluginId: { not: pluginId }, version: { not: null }, dataDeletedAt: null },
    select: { pluginId: true, owns: true },
  })
  return Object.fromEntries(rows.map((r) => [r.pluginId, parseOwns(r.owns)]))
}
