import { accessState, allowsNewWork } from '@/lib/plugins/access/accessState'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'

/**
 * Whether the access of an installed Core plugin lets new work start, read fresh at every call. A
 * plugin built on this machine came from no distribution repository, so nothing about its access can
 * end; one that did and has no record here may not start anything.
 */
export async function accessAllowsNewWork(plugin: { id: string; source: string | null }): Promise<boolean> {
  if (plugin.source === null) return true
  const install = await prisma.corePluginInstall.findUnique({ where: { pluginId: plugin.id } })
  return install !== null && allowsNewWork(accessState(install, now()).state)
}
