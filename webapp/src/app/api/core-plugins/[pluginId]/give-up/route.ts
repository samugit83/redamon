import { z } from 'zod'
import { CoreInstallRefused, giveUpCoreOperation } from '@/lib/corePlugins/install'
import { coreOperation } from '@/lib/corePlugins/routeGuard'

/** POST /api/core-plugins/[pluginId]/give-up `{}` (Root, with its password): ends an operation the updater never began or fell silent on. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const POST = coreOperation('end the operation', z.strictObject({}), async ({ proof, pluginId }) => {
  if (await giveUpCoreOperation({ proof, pluginId })) return { ended: true }
  throw new CoreInstallRefused('at_work', 'The updater is at work on it now. Wait until it is done.')
})
