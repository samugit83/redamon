import { z } from 'zod'
import { addWithKey } from '@/lib/corePlugins/addPlugin'
import { coreOperation } from '@/lib/corePlugins/routeGuard'

/** POST /api/core-plugins/[pluginId]/access-key `{accessKey}` (Root, with its password): renews the access to one plugin. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const POST = coreOperation('store the access key', z.strictObject({ accessKey: z.string().max(10_000) }), ({ proof, body, pluginId }) => (
  addWithKey({ proof, pluginId, accessKey: body.accessKey })))
