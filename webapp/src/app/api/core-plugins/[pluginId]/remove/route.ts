import { z } from 'zod'
import { removeCorePlugin, removeCorePluginAndData } from '@/lib/corePlugins/removal'
import { coreOperation } from '@/lib/corePlugins/routeGuard'

/**
 * POST /api/core-plugins/[pluginId]/remove `{deleteData: false}` or `{deleteData: true, typedId}` (Root, with its
 * password), in every state of the plugin's access. 202: the updater goes on alone and restarts RedAmon.
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.discriminatedUnion('deleteData', [
  z.strictObject({ deleteData: z.literal(false) }),
  z.strictObject({ deleteData: z.literal(true), typedId: z.string().max(100) }),
])

export const POST = coreOperation('remove the plugin', body, ({ proof, body: sent, pluginId }) => (
  sent.deleteData ? removeCorePluginAndData({ proof, pluginId, typedId: sent.typedId }) : removeCorePlugin({ proof, pluginId })), 202)
