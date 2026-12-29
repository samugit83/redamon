import { coreRead } from '@/lib/corePlugins/routeGuard'
import { updateFollow } from '@/lib/corePlugins/updateFollow'

/** GET /api/core-plugins/update-follow (Root): the installed Core plugins that the newest RedAmon would leave behind, and why. */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const GET = coreRead('check the plugins against the new RedAmon', () => updateFollow())
