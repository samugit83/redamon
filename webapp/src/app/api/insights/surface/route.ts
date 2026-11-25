import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { readSurface } from '@/lib/insights/surface'

/**
 * GET /api/insights/surface?projectId= - the attack surface as counts and short
 * lists (plan §5.4), the asset counts through the report's own builders.
 * `graph:read`; every graph read keyed on the project's owner and the project.
 * Counts only: no URL, and never a display-only property.
 */
export async function GET(request: NextRequest) {
  const projectId = request.nextUrl.searchParams.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId || !auth.access) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }
  try {
    return NextResponse.json(await readSurface({ pid: projectId, uid: auth.access.project.userId }))
  } catch (err) {
    return internalError(err, 'The attack surface could not be read')
  }
}
