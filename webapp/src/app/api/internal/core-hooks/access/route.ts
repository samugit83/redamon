/**
 * GET /api/internal/core-hooks/access?plugin=<id>&action=<name>: may this Core plugin do this now?
 * Asked by core_hooks/_runtime/access.py from the agent and the orchestrator, right before a plugin's
 * code would run. It names no project and no person, so the master internal key is its whole guard; a
 * scan container's key is refused.
 */
import { NextRequest, NextResponse } from 'next/server'
import { requireCoreAccess } from '@/lib/corePlugins/requireCoreAccess'
import { corePluginId, name } from '@/lib/corePlugins/schemas/fields'
import { withRouteErrors } from '@/lib/routeErrors'
import { isInternalRequest } from '@/lib/session'

export const runtime = 'nodejs'

export const GET = withRouteErrors('Could not read the access', async (request: NextRequest) => {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const plugin = corePluginId.safeParse(request.nextUrl.searchParams.get('plugin'))
  const action = name.safeParse(request.nextUrl.searchParams.get('action'))
  if (!plugin.success || !action.success) {
    return NextResponse.json({ error: 'plugin and action are needed', code: 'invalid_request' }, { status: 400 })
  }
  const refused = await requireCoreAccess(plugin.data, action.data)
  return NextResponse.json({ plugin: plugin.data, action: action.data, allowed: refused === null, ...(refused && { error: refused.error }) })
})
