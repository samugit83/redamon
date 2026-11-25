import { NextRequest, NextResponse } from 'next/server'
import { requireAlso, requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { readFindingsCharts } from '@/lib/insights/findings'

/**
 * GET /api/insights/findings?projectId= - the Findings tab's chart series over
 * the counted set (plan §5.6). `graph:read`, then `triage:read`: these are
 * Priority Board data. Every graph read is keyed on the project's owner and the
 * project; a block that cannot be read is `null`.
 */
export async function GET(request: NextRequest) {
  const projectId = request.nextUrl.searchParams.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId || !auth.access) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }
  const board = requireAlso(auth, 'triage:read')
  if (board) return board
  try {
    return NextResponse.json(await readFindingsCharts({ pid: projectId, uid: auth.access.project.userId }))
  } catch (err) {
    return internalError(err, 'The finding charts could not be read')
  }
}
