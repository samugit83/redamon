/**
 * A chat session's testing mode (the drawer's Black-box / White-box chip).
 *
 * GET recon:read: the session's mode and pinned snapshot label, for the chip. Holds no code.
 * PUT agent:white_box (W+A) `{mode: "white_box"}`: switch the caller's own session to white-box,
 *     pinning the project's current ready snapshot (the server picks it; the browser never names one).
 *     A session id comes from the browser, so `sessionTicketRefusal` first refuses a session that is
 *     another person's or another project's conversation, and a mode row that already names someone
 *     else or another project is refused too. The mode only ratchets: white -> black is refused,
 *     because code knowledge cannot be removed from a session. Audited with the change. The agent
 *     reads the mode at its next run (POST /api/internal/agent/testing-mode), never mid-run.
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { logValue, withRouteErrors } from '@/lib/routeErrors'
import { isWsSessionId } from '@/lib/wsTicket'
import { refuseWhileActingAs } from '@/lib/authz/actAsRefusals'
import { requirePermission } from '@/lib/authz/guards'
import { sessionTicketRefusal } from '@/lib/authz/conversationRun'
import { ownsRow } from '@/lib/authz/rowOwner'
import { pinnableSnapshot, whiteBoxEnabled } from '@/lib/sourceCode/server'
import { whiteBoxDisabled } from '@/lib/sourceCode/routeHelpers'

interface RouteParams {
  params: Promise<{ id: string; sid: string }>
}

const badSession = () => NextResponse.json({ error: 'Not a session id.', code: 'invalid_session_id' }, { status: 400 })

export const GET = withRouteErrors('Could not read the session mode', async (request: NextRequest, { params }: RouteParams) => {
  const { id, sid } = await params
  const auth = await requirePermission(request, 'recon:read', { projectId: id })
  if (auth instanceof NextResponse) return auth
  if (!isWsSessionId(sid)) return badSession()
  const row = await prisma.agentSessionMode.findUnique({ where: { sessionId: sid } })
  if (!row || row.projectId !== id || row.mode !== 'white_box') {
    return NextResponse.json({ mode: 'black_box', enabled: whiteBoxEnabled() })
  }
  const snap = row.snapshotId
    ? await prisma.codeSnapshot.findUnique({ where: { id: row.snapshotId },
        select: { id: true, label: true, commitSha: true, manifestSha256: true, status: true, briefStatus: true } })
    : null
  const source = await prisma.projectCodeSource.findUnique({ where: { projectId: id }, select: { currentSnapshotId: true } })
  return NextResponse.json({
    mode: 'white_box', enabled: whiteBoxEnabled(),
    snapshot: snap ? { id: snap.id, label: snap.label, sha7: (snap.commitSha || snap.manifestSha256).slice(0, 7),
                       status: snap.status, briefStatus: snap.briefStatus } : null,
    newerAvailable: Boolean(source?.currentSnapshotId && snap && source.currentSnapshotId !== snap.id),
    since: (row.history as Array<{ at?: string }>)?.[0]?.at ?? row.createdAt.toISOString(),
  })
})

export const PUT = withRouteErrors('Could not change the session mode', async (request: NextRequest, { params }: RouteParams) => {
  if (!whiteBoxEnabled()) return whiteBoxDisabled()
  const { id, sid } = await params
  const auth = await requirePermission(request, 'agent:white_box', { projectId: id, fresh: true })
  if (auth instanceof NextResponse) return auth
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const acting = await refuseWhileActingAs({ session: auth.session, targetUserId: auth.effective.userId }, 'use_source_code')
  if (acting) return acting
  if (!isWsSessionId(sid)) return badSession()
  const parsed = await readJsonBody(request)
  if (parsed instanceof NextResponse) return parsed
  const mode = parsed.body.mode
  if (mode !== 'white_box' && mode !== 'black_box') {
    return NextResponse.json({ error: 'mode must be white_box or black_box.', code: 'invalid_field', field: 'mode' }, { status: 400 })
  }
  const person = auth.effective.userId
  const notYours = await sessionTicketRefusal({ sessionId: sid, userId: person, projectId: id })
  if (notYours) return notYours
  const existing = await prisma.agentSessionMode.findUnique({ where: { sessionId: sid } })
  if (existing && (!ownsRow({ userId: person }, existing.userId) || existing.projectId !== id)) {
    console.warn(`[rbac] session_mode_not_yours session=${logValue(sid)} project=${id}`)
    return NextResponse.json(
      { error: "This session belongs to another person's or another project's conversation.", code: 'session_not_yours' },
      { status: 403 })
  }
  if (mode === 'black_box') {
    if (existing?.mode === 'white_box') {
      return NextResponse.json(
        { error: "Code knowledge can't be removed from a session. Start a new session for black-box.", code: 'downgrade_refused' },
        { status: 409 })
    }
    return NextResponse.json({ mode: 'black_box', changed: false })
  }
  if (existing?.mode === 'white_box') return NextResponse.json({ mode: 'white_box', changed: false, snapshotId: existing.snapshotId })
  const snap = await pinnableSnapshot(id)
  if ('why' in snap) {
    const text = snap.why === 'no_source_code'
      ? 'This project has no source code attached. Add it in Project Settings > Source Code.'
      : "The project's source code is not ready yet."
    return NextResponse.json({ error: text, code: snap.why }, { status: 409 })
  }
  const actor = auditActorOf(sessionActor(auth.session), person)
  const conversation = await prisma.conversation.findUnique({ where: { sessionId: sid }, select: { iterationCount: true } })
  const entry = { mode: 'white_box', snapshotId: snap.id, byId: auth.session.userId, at: new Date().toISOString(),
                  afterIterations: conversation?.iterationCount ?? 0 }
  await auditedTransaction(prisma, async (tx) => {
    await tx.agentSessionMode.upsert({
      where: { sessionId: sid },
      create: { sessionId: sid, projectId: id, userId: person, mode: 'white_box', snapshotId: snap.id, history: [entry] },
      update: { mode: 'white_box', snapshotId: snap.id, history: [...((existing?.history as object[]) ?? []), entry] },
    })
    await writeAuditTx(tx, {
      actorId: actor.actorId,
      ...(actor.actorEmail ? { actorEmail: actor.actorEmail } : {}),
      projectId: id,
      permission: auth.permission,
      action: 'agent.white_box_enabled',
      targetType: 'conversation',
      targetId: sid,
      before: { mode: existing?.mode ?? 'black_box' },
      after: { mode: 'white_box', snapshotId: snap.id, label: snap.label, commitSha: snap.commitSha,
               afterIterations: entry.afterIterations },
      source: 'api',
    })
  })
  return NextResponse.json({ mode: 'white_box', changed: true, snapshotId: snap.id,
                             label: snap.label, sha7: (snap.commitSha || snap.manifestSha256).slice(0, 7) })
})
