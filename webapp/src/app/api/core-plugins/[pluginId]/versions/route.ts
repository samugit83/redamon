import { versionsOf } from '@/lib/corePlugins/addPlugin'
import { coreRead } from '@/lib/corePlugins/routeGuard'

/** GET /api/core-plugins/[pluginId]/versions (Root): what the plugin's own repository offers now, read with its stored key. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const GET = coreRead('read its versions', ({ pluginId }) => versionsOf(pluginId))
