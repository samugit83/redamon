import { z } from 'zod'
import { stageCoreInstall } from '@/lib/corePlugins/install'
import { repositoryFor } from '@/lib/corePlugins/repositoryFor'
import { coreOperation } from '@/lib/corePlugins/routeGuard'
import { version } from '@/lib/corePlugins/schemas/fields'
import { distSource } from '@/lib/plugins/schemas/listing'

/**
 * POST /api/core-plugins/[pluginId]/install `{version, repository?}` (Root, with its password): downloads and
 * checks the version and hands it to the updater. 202: the updater goes on alone and restarts RedAmon.
 * Without `repository`, a plugin that was removed is installed again from where it came.
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.strictObject({ version, repository: distSource.optional() })

export const POST = coreOperation('install the plugin', body, async ({ proof, body: { version, repository }, pluginId }) => (
  stageCoreInstall({ proof, version, repository: await repositoryFor(pluginId, repository) })), 202)
