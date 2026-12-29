import { readOperation } from '@/lib/corePlugins/operation'
import { coreRead } from '@/lib/corePlugins/routeGuard'

/** GET /api/core-plugins/[pluginId]/operation (Root): what is under way on the plugin, or how the last operation ended. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const GET = coreRead('read the operation', ({ pluginId }) => readOperation(pluginId))
