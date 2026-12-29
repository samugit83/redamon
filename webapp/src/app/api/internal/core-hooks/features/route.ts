/**
 * GET /api/internal/core-hooks/features?feature=<name>: may this feature of a Core plugin start new
 * work? Asked by core_hooks/features.py from the agent and the orchestrator. It names no project
 * and no person, so the master internal key is its whole guard; a scan container's key is refused.
 */
import { NextRequest, NextResponse } from 'next/server'
import { FEATURE_NAME, featureAvailable } from '@/lib/corePlugins/featureCheck'
import { withRouteErrors } from '@/lib/routeErrors'
import { isInternalRequest } from '@/lib/session'

export const runtime = 'nodejs'

export const GET = withRouteErrors('Could not read the feature', async (request: NextRequest) => {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const feature = request.nextUrl.searchParams.get('feature') ?? ''
  if (!FEATURE_NAME.test(feature)) {
    return NextResponse.json({ error: 'Not a feature name', code: 'invalid_feature' }, { status: 400 })
  }
  return NextResponse.json({ feature, available: await featureAvailable(feature) })
})
