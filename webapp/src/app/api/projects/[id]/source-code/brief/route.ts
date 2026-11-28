/**
 * The Code Intelligence Brief of a project snapshot.
 *
 * GET  recon:read at Raw data & files (R*): the brief is written from the code, so it is raw data,
 *      like workspace files. `?snapshotId=` names one of the project's snapshots; default the current.
 * POST project:source_code: rebuild the current snapshot's brief on the project's agent model (a
 *      collaborator records a `code_brief` spend first). Audited.
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { agentFetch } from '@/lib/agentFetch'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { upstreamFailureResponse, withRouteErrors } from '@/lib/routeErrors'
import { refuseWhileActingAs } from '@/lib/authz/actAsRefusals'
import { requireLevel, requirePermission } from '@/lib/authz/guards'
import { recordFeatureSpend } from '@/lib/authz/ownerSpend'
import { whiteBoxEnabled } from '@/lib/sourceCode/server'
import { projectModel, whiteBoxDisabled } from '@/lib/sourceCode/routeHelpers'

interface RouteParams {
  params: Promise<{ id: string }>
}

async function snapshotFor(projectId: string, wanted: string | null) {
  const source = await prisma.projectCodeSource.findUnique({ where: { projectId }, select: { currentSnapshotId: true } })
  const id = wanted || source?.currentSnapshotId
  if (!id) return null
  const snap = await prisma.codeSnapshot.findUnique({ where: { id } })
  return snap && snap.projectId === projectId ? snap : null
}

export const GET = withRouteErrors('Could not read the code brief', async (request: NextRequest, { params }: RouteParams) => {
  const { id } = await params
  const auth = await requirePermission(request, 'recon:read', { projectId: id })
  if (auth instanceof NextResponse) return auth
  const raw = requireLevel(auth, 'R*')
  if (raw) return raw
  const snap = await snapshotFor(id, request.nextUrl.searchParams.get('snapshotId'))
  if (!snap) return NextResponse.json({ error: 'No such snapshot on this project.', code: 'not_found' }, { status: 404 })
  let res: Response
  try {
    res = await agentFetch(`/code-intel/snapshots/${encodeURIComponent(snap.id)}/brief?projectId=${encodeURIComponent(id)}`,
      { method: 'GET' }, { timeoutMs: 15_000 })
  } catch (err) {
    return upstreamFailureResponse('agent', (err as { cause_?: unknown }).cause_ ?? err, 'Could not read the code brief')
  }
  if (!res.ok) return NextResponse.json({ error: 'The agent could not read the brief.', code: 'agent_error' }, { status: 502 })
  const body = await res.json()
  return NextResponse.json({ snapshotId: snap.id, label: snap.label, commitSha: snap.commitSha,
                             briefStatus: snap.briefStatus, briefModel: snap.briefModel, ...body })
})

export const POST = withRouteErrors('Could not rebuild the code brief', async (request: NextRequest, { params }: RouteParams) => {
  if (!whiteBoxEnabled()) return whiteBoxDisabled()
  const { id } = await params
  const auth = await requirePermission(request, 'project:source_code', { projectId: id, fresh: true })
  if (auth instanceof NextResponse) return auth
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const acting = await refuseWhileActingAs({ session: auth.session, targetUserId: auth.effective.userId }, 'use_source_code')
  if (acting) return acting
  const snap = await snapshotFor(id, null)
  if (!snap || snap.status !== 'ready') {
    return NextResponse.json({ error: 'The project has no ready snapshot to brief.', code: 'source_code_not_ready' }, { status: 409 })
  }
  const spend = await recordFeatureSpend(auth, 'code_brief')
  if (spend) return spend
  const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
  const model = await projectModel(id)
  await auditedTransaction(prisma, async (tx) => {
    await tx.codeSnapshot.update({ where: { id: snap.id }, data: { briefStatus: 'building', error: '' } })
    await writeAuditTx(tx, {
      actorId: actor.actorId,
      ...(actor.actorEmail ? { actorEmail: actor.actorEmail } : {}),
      projectId: id,
      permission: auth.permission,
      action: 'source_code.brief_rebuild',
      targetType: 'project',
      targetId: id,
      before: { briefStatus: snap.briefStatus, briefModel: snap.briefModel },
      after: { snapshotId: snap.id, model },
      source: 'api',
    })
  })
  let res: Response
  try {
    res = await agentFetch(`/code-intel/snapshots/${encodeURIComponent(snap.id)}/brief`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectId: id, label: snap.label, force: true }),
    }, { timeoutMs: 15_000 })
  } catch (err) {
    await prisma.codeSnapshot.update({ where: { id: snap.id }, data: { briefStatus: snap.briefStatus } })
    return upstreamFailureResponse('agent', (err as { cause_?: unknown }).cause_ ?? err, 'Could not rebuild the code brief')
  }
  if (!res.ok && res.status !== 409) {
    await prisma.codeSnapshot.update({ where: { id: snap.id }, data: { briefStatus: snap.briefStatus } })
    return NextResponse.json({ error: 'The agent refused to rebuild the brief.', code: 'agent_error' }, { status: 502 })
  }
  return NextResponse.json({ started: true, snapshotId: snap.id }, { status: 202 })
})
