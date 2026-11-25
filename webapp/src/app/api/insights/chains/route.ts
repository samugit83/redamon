import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { readChains } from '@/lib/insights/chains'

const MAX_CHAIN_ID = 200

/**
 * GET /api/insights/chains?projectId=&chain= - the agent's attack chains (plan
 * §5.5): structure, counts, tool success and daily activity; with `chain=` that
 * chain's ordered steps. `graph:read`: every member reads the structure. Step
 * content is raw data: every chain node goes through stripStepContent with the
 * caller's access before the answer is shaped, so below R* the step output,
 * commands, lessons and final outcome are not sent.
 */
export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams
  const projectId = params.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId || !auth.access) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }
  const chain = (params.get('chain') ?? '').trim().slice(0, MAX_CHAIN_ID) || null
  try {
    return NextResponse.json(await readChains({ pid: projectId, uid: auth.access.project.userId }, auth.access, chain))
  } catch (err) {
    return internalError(err, 'The agent chains could not be read')
  }
}
