import { z } from 'zod'
import { stageCoreInstall } from '@/lib/corePlugins/install'
import { repositoryFor } from '@/lib/corePlugins/repositoryFor'
import { coreOperation } from '@/lib/corePlugins/routeGuard'
import { version } from '@/lib/corePlugins/schemas/fields'

/** POST /api/core-plugins/[pluginId]/update `{version}` (Root, with its password): as install, from where the plugin came. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const POST = coreOperation('update the plugin', z.strictObject({ version }), async ({ proof, body, pluginId }) => (
  stageCoreInstall({ proof, version: body.version, repository: await repositoryFor(pluginId) })), 202)
