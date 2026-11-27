/**
 * POST /api/internal/code-intel/snapshots/[snapshotId]: the agent's snapshot job reports a step
 * (materializing, indexing, ready, failed; the brief's building, ready, failed, loop_deferred).
 * Internal key only. A `ready` snapshot becomes the project's current one unless a newer one
 * already is, and snapshots nobody needs any more are collected (lib/sourceCode/server.ts).
 */
import { NextRequest, NextResponse } from 'next/server'
import { isInternalRequest } from '@/lib/session'
import { withRouteErrors } from '@/lib/routeErrors'
import { applyStatus, type StatusReport } from '@/lib/sourceCode/server'

export const runtime = 'nodejs'

interface RouteParams {
  params: Promise<{ snapshotId: string }>
}

export const POST = withRouteErrors('Could not record the snapshot status', async (request: NextRequest, { params }: RouteParams) => {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const { snapshotId } = await params
  const body = await request.json().catch(() => null) as (StatusReport & { projectId?: unknown }) | null
  if (!body || typeof body.projectId !== 'string' || !/^[a-z0-9]{8,64}$/.test(snapshotId)) {
    return NextResponse.json({ error: 'Not a snapshot report', code: 'invalid_request' }, { status: 400 })
  }
  const ok = await applyStatus(snapshotId, body.projectId, body)
  if (!ok) return NextResponse.json({ error: 'No such snapshot', code: 'not_found' }, { status: 404 })
  return NextResponse.json({ ok: true })
})
