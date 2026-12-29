import { pluginIdOfRepository } from '@/lib/plugins/access/accessKey'
import prisma from '@/lib/prisma'
import { CoreInstallRefused } from './install'

/** The repository an installation of `pluginId` reads: the one asked for, when it is that plugin's, or where the plugin came from. */
export async function repositoryFor(pluginId: string, asked?: string): Promise<string> {
  if (asked !== undefined) {
    if (pluginIdOfRepository(asked) === pluginId) return asked
    throw new CoreInstallRefused('wrong_repository', `${asked} is not the repository of ${pluginId}.`)
  }
  const row = await prisma.corePluginInstall.findUnique({ where: { pluginId }, select: { source: true } })
  if (row?.source) return row.source
  throw new CoreInstallRefused('no_source', `RedAmon does not know which repository ${pluginId} comes from. Add it with its access key or its repository first.`)
}
