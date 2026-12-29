import type { NextRequest } from 'next/server'
import { z } from 'zod'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { actingAsRefusal } from '@/lib/authz/actAsRefusals'
import { addSandboxedKey } from '@/lib/plugins/access/addKey'
import { PLUGIN_ID_RE } from '@/lib/plugins/ids'
import { LifecycleError } from '@/lib/plugins/lifecycleCommon'
import { lifecyclePost } from '@/lib/plugins/lifecycleRoutes'
import { getSession } from '@/lib/session'

/**
 * POST /api/plugins/access-keys `{accessKey, pluginId?}` (admin): stores the access key of a private
 * Sandboxed plugin, and answers which plugins it opens, never anything of the key. `pluginId` says
 * whose access is being renewed. A Core plugin's key is refused: Root adds that one.
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.strictObject({ accessKey: z.string().max(10_000), pluginId: z.string().regex(PLUGIN_ID_RE).optional() })

export async function POST(request: NextRequest) {
  return lifecyclePost(request, 'store a plugin access key', async (sent) => {
    const session = (await getSession())!
    const acting = await actingAsRefusal({ session, always: true }, 'store_plugin_key')
    if (acting) throw new LifecycleError(403, acting.code, acting.error, undefined, { action: acting.action })
    const asked = body.safeParse(sent)
    // Without zod's message, which could quote what was sent.
    if (!asked.success) throw new LifecycleError(400, 'invalid_request', 'accessKey is needed, and pluginId is a plugin id.')
    return addSandboxedKey({ ...asked.data, actor: auditActorOf(sessionActor(session)) })
  })
}
