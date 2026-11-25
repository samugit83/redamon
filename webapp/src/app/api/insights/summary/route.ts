import { NextRequest, NextResponse } from 'next/server'
import { requireAlso, requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { readSummary } from '@/lib/insights/summary'

/**
 * GET /api/insights/summary?projectId= - Insights' header, brief, cards and
 * Overview rail (plan §5.1). `graph:read`; the Priority Board blocks (sections,
 * tiers, decided-by) only with `triage:read` too, else `null`. Every graph read
 * is keyed on the project's owner (the tenant) and the project. A block that
 * cannot be read is `null`, never zeros.
 */
export async function GET(request: NextRequest) {
  const projectId = request.nextUrl.searchParams.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId || !auth.access) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }
  const tenant = auth.access.project.userId
  const boardRead = requireAlso(auth, 'triage:read') === null
  try {
    const summary = await readSummary({ pid: projectId, uid: tenant }, { boardRead, access: auth.access })
    return NextResponse.json(summary)
  } catch (err) {
    return internalError(err, 'The Insights summary could not be read')
  }
}
