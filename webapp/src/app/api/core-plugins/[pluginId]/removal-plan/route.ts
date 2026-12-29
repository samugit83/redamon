import { removalPlan } from '@/lib/corePlugins/removal'
import { coreRead } from '@/lib/corePlugins/routeGuard'

/** GET /api/core-plugins/[pluginId]/removal-plan (Root): what stands in the way of removing it, and what deleting its data deletes. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const GET = coreRead('read what removing the plugin does', ({ pluginId }) => removalPlan(pluginId))
