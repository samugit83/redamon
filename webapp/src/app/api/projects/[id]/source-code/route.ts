/**
 * The project's source code for white-box sessions (Project Settings > Source Code).
 *
 * GET    recon:read: where the code comes from and its snapshots' status. Holds no code.
 * PUT    project:source_code (W+A), plus workspace:read for a workspace folder or workspace:import
 *        for GitHub: attach (or replace) the source and take a snapshot. The GitHub token is the
 *        person's own (Settings > API Keys), sent to the agent once and never stored; under act-as
 *        no token is sent (public repositories only). The brief runs on the owner's model, so a
 *        collaborator's attach records a `code_brief` spend first. Audited with the change.
 * DELETE project:source_code: remove the source and every snapshot. Sessions that pinned one fail
 *        closed at their next run (their code tools disappear).
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { withRouteErrors } from '@/lib/routeErrors'
import { refuseWhileActingAs } from '@/lib/authz/actAsRefusals'
import { requirePermission } from '@/lib/authz/guards'
import { recordFeatureSpend } from '@/lib/authz/ownerSpend'
import { collectGarbage, deleteProjectCode, parseSource, startSnapshot, statusView, whiteBoxEnabled } from '@/lib/sourceCode/server'
import { githubTokenFor, projectModel, sourcePermissionRefusal, whiteBoxDisabled } from '@/lib/sourceCode/routeHelpers'

interface RouteParams {
  params: Promise<{ id: string }>
}

export const GET = withRouteErrors('Could not read the project source code', async (request: NextRequest, { params }: RouteParams) => {
  const { id } = await params
  const auth = await requirePermission(request, 'recon:read', { projectId: id })
  if (auth instanceof NextResponse) return auth
  return NextResponse.json(await statusView(id))
})

export const PUT = withRouteErrors('Could not attach the source code', async (request: NextRequest, { params }: RouteParams) => {
  if (!whiteBoxEnabled()) return whiteBoxDisabled()
  const { id } = await params
  const auth = await requirePermission(request, 'project:source_code', { projectId: id, fresh: true })
  if (auth instanceof NextResponse) return auth
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const acting = await refuseWhileActingAs({ session: auth.session, targetUserId: auth.effective.userId }, 'use_source_code')
  if (acting) return acting
  const parsed = await readJsonBody(request)
  if (parsed instanceof NextResponse) return parsed
  const source = parseSource(parsed.body)
  if ('error' in source) {
    return NextResponse.json({ error: source.error, code: 'invalid_field', field: source.field }, { status: 400 })
  }
  const second = sourcePermissionRefusal(auth, source)
  if (second) return second
  const spend = await recordFeatureSpend(auth, 'code_brief')
  if (spend) return spend
  const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
  const model = await projectModel(id)
  const existed = await auditedTransaction(prisma, async (tx) => {
    const before = await tx.projectCodeSource.findUnique({ where: { projectId: id } })
    await tx.projectCodeSource.upsert({
      where: { projectId: id },
      create: { projectId: id, kind: source.kind, sourceRef: source.sourceRef as object, excludes: source.excludes,
                label: source.label, updatedById: auth.effective.userId },
      update: { kind: source.kind, sourceRef: source.sourceRef as object, excludes: source.excludes,
                label: source.label, updatedById: auth.effective.userId },
    })
    await writeAuditTx(tx, {
      actorId: actor.actorId,
      ...(actor.actorEmail ? { actorEmail: actor.actorEmail } : {}),
      projectId: id,
      permission: auth.permission,
      action: 'source_code.attach',
      targetType: 'project',
      targetId: id,
      before: before ? { kind: before.kind, label: before.label } : null,
      after: { kind: source.kind, label: source.label, sourceRef: source.sourceRef, excludes: source.excludes, model },
      source: 'api',
    })
    return before !== null
  })
  const token = await githubTokenFor(auth, source)
  const started = await startSnapshot({ projectId: id, actorId: auth.effective.userId, source, githubToken: token })
  if ('error' in started) {
    return NextResponse.json({ error: started.error, code: started.code }, { status: started.status })
  }
  return NextResponse.json({ snapshotId: started.snapshotId, replaced: existed, tokenUsed: Boolean(token) }, { status: 202 })
})

export const DELETE = withRouteErrors('Could not remove the source code', async (request: NextRequest, { params }: RouteParams) => {
  const { id } = await params
  const auth = await requirePermission(request, 'project:source_code', { projectId: id, fresh: true })
  if (auth instanceof NextResponse) return auth
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const acting = await refuseWhileActingAs({ session: auth.session, targetUserId: auth.effective.userId }, 'use_source_code')
  if (acting) return acting
  const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
  const removed = await auditedTransaction(prisma, async (tx) => {
    const before = await tx.projectCodeSource.findUnique({ where: { projectId: id } })
    if (!before) return false
    await tx.projectCodeSource.delete({ where: { projectId: id } })
    await tx.codeSnapshot.deleteMany({ where: { projectId: id } })
    await writeAuditTx(tx, {
      actorId: actor.actorId,
      ...(actor.actorEmail ? { actorEmail: actor.actorEmail } : {}),
      projectId: id,
      permission: auth.permission,
      action: 'source_code.remove',
      targetType: 'project',
      targetId: id,
      before: { kind: before.kind, label: before.label },
      after: null,
      source: 'api',
    })
    return true
  })
  if (removed) {
    await deleteProjectCode(id)
    await collectGarbage(id).catch(() => [])
  }
  return NextResponse.json({ removed })
})
