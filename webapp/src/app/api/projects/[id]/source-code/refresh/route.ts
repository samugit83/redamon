/**
 * POST /api/projects/[id]/source-code/refresh: take a new snapshot of the project's attached source
 * (GitHub: the ref's newest commit; workspace: the folder as it is now). project:source_code plus the
 * kind's second permission; the person's own GitHub token; a collaborator records a `code_brief`
 * spend first. Sessions keep the snapshot they pinned; new sessions get the new one once it is ready.
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { withRouteErrors } from '@/lib/routeErrors'
import { refuseWhileActingAs } from '@/lib/authz/actAsRefusals'
import { requirePermission } from '@/lib/authz/guards'
import { recordFeatureSpend } from '@/lib/authz/ownerSpend'
import { parseSource, startSnapshot, whiteBoxEnabled } from '@/lib/sourceCode/server'
import { githubTokenFor, projectModel, sourcePermissionRefusal, whiteBoxDisabled } from '@/lib/sourceCode/routeHelpers'

interface RouteParams {
  params: Promise<{ id: string }>
}

export const POST = withRouteErrors('Could not refresh the source code', async (request: NextRequest, { params }: RouteParams) => {
  if (!whiteBoxEnabled()) return whiteBoxDisabled()
  const { id } = await params
  const auth = await requirePermission(request, 'project:source_code', { projectId: id, fresh: true })
  if (auth instanceof NextResponse) return auth
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const acting = await refuseWhileActingAs({ session: auth.session, targetUserId: auth.effective.userId }, 'use_source_code')
  if (acting) return acting
  const row = await prisma.projectCodeSource.findUnique({ where: { projectId: id } })
  if (!row) {
    return NextResponse.json({ error: 'This project has no source code attached.', code: 'no_source_code' }, { status: 404 })
  }
  const source = parseSource({ kind: row.kind, ...(row.sourceRef as object), excludes: row.excludes })
  if ('error' in source) {
    return NextResponse.json({ error: source.error, code: 'invalid_source' }, { status: 409 })
  }
  const second = sourcePermissionRefusal(auth, source)
  if (second) return second
  const spend = await recordFeatureSpend(auth, 'code_brief')
  if (spend) return spend
  const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
  const model = await projectModel(id)
  await auditedTransaction(prisma, async (tx) => {
    await tx.projectCodeSource.update({ where: { projectId: id }, data: { updatedById: auth.effective.userId } })
    await writeAuditTx(tx, {
      actorId: actor.actorId,
      ...(actor.actorEmail ? { actorEmail: actor.actorEmail } : {}),
      projectId: id,
      permission: auth.permission,
      action: 'source_code.refresh',
      targetType: 'project',
      targetId: id,
      before: null,
      after: { kind: source.kind, label: source.label, sourceRef: source.sourceRef, model },
      source: 'api',
    })
  })
  const token = await githubTokenFor(auth, source)
  const started = await startSnapshot({ projectId: id, actorId: auth.effective.userId, source, githubToken: token })
  if ('error' in started) {
    return NextResponse.json({ error: started.error, code: started.code }, { status: started.status })
  }
  return NextResponse.json({ snapshotId: started.snapshotId, tokenUsed: Boolean(token) }, { status: 202 })
})
