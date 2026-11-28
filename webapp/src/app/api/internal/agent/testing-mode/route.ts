/**
 * POST /api/internal/agent/testing-mode: the agent asks, at the start of EVERY run, whether the
 * session is white-box and which snapshot it pinned (agentic/code_intel/session.py).
 *
 * The body carries the run's person (the ticket's `sub`), the admin under act-as (`act`), the
 * project and the session, which the agent took from its verified ticket; the internal key is
 * global, so the ids are trusted only as that ticket's. The session's mode row must be the
 * person's and on this project (a session id comes from the browser), and the person must still
 * hold `agent:white_box` there, read fresh, as authorize-decision does. A refusal answers
 * `{mode: "white_box", refused}`: the agent keeps the label (what it read stays in its context)
 * and drops the code tools and the brief for that run. A removed or failed snapshot is a refusal
 * too. Anything that is not a white-box row of this person on this project is black-box.
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { isInternalRequest } from '@/lib/session'
import { logValue, withRouteErrors } from '@/lib/routeErrors'
import { isWsSessionId } from '@/lib/wsTicket'
import { ActAsNotAllowedError, can } from '@/lib/authz/can'
import { rbacFlags } from '@/lib/authz/flags'
import { loadPrincipal } from '@/lib/authz/principal'
import { ownsRow } from '@/lib/authz/rowOwner'
import { whiteBoxEnabled } from '@/lib/sourceCode/server'

export const runtime = 'nodejs'

const MAX_ID = 200
const id = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_ID

function refused(code: string, message: string) {
  return NextResponse.json({ mode: 'white_box', refused: { code, message } })
}

export const POST = withRouteErrors('Could not read the session testing mode', async (request: NextRequest) => {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const body = await request.json().catch(() => null) as Record<string, unknown> | null
  if (!body || !id(body.userId) || !id(body.projectId) || !isWsSessionId(body.sessionId)
      || (body.actorId !== undefined && body.actorId !== null && !id(body.actorId))) {
    return NextResponse.json({ error: 'Not a testing-mode check', code: 'invalid_request' }, { status: 400 })
  }
  const { userId, projectId, sessionId } = body as { userId: string; projectId: string; sessionId: string }
  const actorId = typeof body.actorId === 'string' && body.actorId !== userId ? body.actorId : null
  if (!whiteBoxEnabled()) return NextResponse.json({ mode: 'black_box' })
  const row = await prisma.agentSessionMode.findUnique({ where: { sessionId } })
  if (!row || row.mode !== 'white_box') return NextResponse.json({ mode: 'black_box' })
  if (!ownsRow({ userId }, row.userId) || row.projectId !== projectId) {
    console.warn(`[rbac] testing_mode_run_mismatch session=${logValue(sessionId)}`)
    return NextResponse.json({ mode: 'black_box' })
  }
  const person = await loadPrincipal(userId, { fresh: true })
  const actor = actorId ? await loadPrincipal(actorId, { fresh: true }) : null
  if (!person || (actorId && !actor)) return refused('deleted', 'the account is gone')
  if (rbacFlags().identity && (person.status !== 'active' || (actor && actor.status !== 'active'))) {
    return refused('account_inactive', 'the account is not active')
  }
  let decision
  try {
    decision = actor
      ? await can(actor, 'agent:white_box', { projectId, actingAs: person, fresh: true })
      : await can(person, 'agent:white_box', { projectId, fresh: true })
  } catch (e) {
    if (e instanceof ActAsNotAllowedError) return refused('act_as_refused', 'acting as this account is no longer allowed')
    throw e
  }
  if (!decision.allowed) {
    return refused(decision.reason ?? 'forbidden', "you no longer hold permission to use this project's source code (agent:white_box)")
  }
  const snap = row.snapshotId ? await prisma.codeSnapshot.findUnique({ where: { id: row.snapshotId } }) : null
  if (!snap || snap.projectId !== projectId) return refused('source_code_removed', "the project's source code was removed")
  if (snap.status !== 'ready' || !snap.manifestSha256) return refused('source_code_not_ready', 'the pinned snapshot is not ready')
  // How many iterations the conversation had when its person switched it: 0 is white-box from the
  // start, more is a Grey-box upgrade. The agent cannot tell from its own trace, since a run that
  // failed closed (snapshot still indexing, webapp briefly away) also leaves a trace behind.
  const firstWhite = (Array.isArray(row.history) ? row.history as Array<{ mode?: string; afterIterations?: unknown }> : [])
    .find((e) => e?.mode === 'white_box')
  const after = typeof firstWhite?.afterIterations === 'number' ? Math.max(0, Math.floor(firstWhite.afterIterations)) : 0
  return NextResponse.json({
    mode: 'white_box',
    snapshot: { id: snap.id, label: snap.label, commitSha: snap.commitSha, manifestSha256: snap.manifestSha256,
                briefStatus: snap.briefStatus },
    upgradedAfterIterations: after,
  })
})
