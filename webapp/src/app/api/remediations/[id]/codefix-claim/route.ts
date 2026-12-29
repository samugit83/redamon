/**
 * /api/remediations/[id]/codefix-claim - one CodeFix session per fix item.
 *
 *   POST    takes the item for a session: `in_progress` under its session id, only while no live
 *           session holds it (the item is not `in_progress`, or its heartbeat is stale). Otherwise
 *           409, and the run stops before it clones. Every run asks here first, one started on a
 *           socket that was already open included, so this is also where a run is refused while a
 *           Core plugin is being installed (409 core_plugin_operation).
 *   PATCH   the holder's heartbeat, every 30 seconds. 409 once the session no longer holds it.
 *   DELETE  the holder's release, carrying the run's ending (status, notes, blocks, PR fields).
 *           From anyone else it changes nothing: 409.
 *
 * Two sessions on one item would share a worktree (the second clone deletes the first) and
 * force-push the same branch, and one session's teardown would reset an item another holds. Each
 * write is one conditional updateMany, so two callers can never both win: the triage run's publish
 * claim (claimPublish in lib/triageRun.ts).
 *
 * The CodeFix agent calls with the internal key and names its ticket's project, which must be the
 * item's: the key passes every project's items. Its ticket was minted for codefix:run on that
 * project. A browser caller may only claim, asking codefix:run on the item's project, which gives
 * nothing a holder of it lacks (starting a run claims too). The heartbeat and the release are the
 * running agent's alone: from a browser they answer 404, so one person cannot keep alive or end
 * another person's run, and no browser caller is told whose session holds an item. The tenant is
 * the project's owner; the claim records the person's session, never an account.
 */
import { NextRequest, NextResponse } from 'next/server'
import type { Prisma } from '@prisma/client'
import prisma from '@/lib/prisma'
import { internalError } from '@/lib/routeErrors'
import { isInternalRequest } from '@/lib/session'
import { requireEffectiveUser } from '@/lib/access'
import { requirePermission } from '@/lib/authz/guards'
import { coreOperationResponse } from '@/lib/corePlugins/maintenance'
import { isWsSessionId } from '@/lib/wsTicket'

interface RouteParams {
  params: Promise<{ id: string }>
}

/**
 * A claim whose heartbeat is older than this was left by an agent that stopped (a crash, a
 * restart), and the next session may take it. The agent beats every 30 seconds
 * (CLAIM_HEARTBEAT_SECONDS in agentic/cypherfix_codefix/orchestrator.py).
 */
export const CLAIM_STALE_MS = 2 * 60_000

/** The statuses a run's ending may leave the item in; `in_progress` is the claim's own. */
const ENDING_STATUSES = new Set(['pending', 'pr_created', 'no_fix', 'failed'])
const ENDING_TEXT_FIELDS = ['agentNotes', 'fixBranch', 'prUrl', 'prStatus'] as const
const RELEASE_FIELDS = new Set(['sessionId', 'projectId', 'status', 'fileChanges', ...ENDING_TEXT_FIELDS])

const NOT_FOUND = () => NextResponse.json({ error: 'Remediation not found' }, { status: 404 })
const badRequest = (error: string) => NextResponse.json({ error }, { status: 400 })

type Body = Record<string, unknown>
interface Holder { body: Body; projectId: string; sessionId: string; internal: boolean }

/** The item's project and the session asking for it, or the answer that refuses them. */
async function holderRequest(request: NextRequest, id: string): Promise<Holder | NextResponse> {
  const internal = isInternalRequest(request)
  let projectId: string | undefined
  if (!internal) {
    const eff = await requireEffectiveUser()
    if (eff instanceof NextResponse) return eff
    const row = await prisma.remediation.findUnique({ where: { id }, select: { projectId: true } })
    if (!row) return NOT_FOUND()
    const auth = await requirePermission(request, 'codefix:run', { projectId: row.projectId })
    if (auth instanceof NextResponse) return auth
    projectId = row.projectId
  }

  const raw: unknown = await request.json().catch(() => null)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return badRequest('Body must be an object')
  const body = raw as Body

  if (internal) {
    if (typeof body.projectId !== 'string' || !body.projectId) return badRequest('projectId is required')
    const row = await prisma.remediation.findUnique({ where: { id }, select: { projectId: true } })
    // Another project's item answers like a missing one: its id stays unconfirmed.
    if (!row || row.projectId !== body.projectId) return NOT_FOUND()
    projectId = row.projectId
  }

  if (!isWsSessionId(body.sessionId)) {
    return badRequest('sessionId must be 1-200 characters, with no control characters')
  }
  return { body, projectId: projectId!, sessionId: body.sessionId, internal }
}

/** The running agent's own calls (heartbeat, release): a browser caller meets a missing route. */
function agentOnly(request: NextRequest): NextResponse | null {
  return isInternalRequest(request) ? null : NextResponse.json({ error: 'Not found' }, { status: 404 })
}

/**
 * 409. The agent hears which session holds the item now (empty when nobody does), for its log; a
 * browser caller only that someone does.
 */
async function conflict(asked: Holder, id: string, error: string, code: string): Promise<NextResponse> {
  if (!asked.internal) return NextResponse.json({ error, code }, { status: 409 })
  const row = await prisma.remediation.findUnique({
    where: { id },
    select: { status: true, agentSessionId: true, agentHeartbeatAt: true },
  })
  const held = row?.status === 'in_progress'
  return NextResponse.json(
    {
      error,
      code,
      holder: held ? row.agentSessionId : '',
      heartbeatAt: held ? row.agentHeartbeatAt : null,
    },
    { status: 409 },
  )
}

type Ending = Prisma.RemediationUpdateManyMutationInput & { status: string }

function endingOf(body: Body): Ending | NextResponse {
  const rejected = Object.keys(body).filter((k) => !RELEASE_FIELDS.has(k))
  if (rejected.length > 0) return badRequest(`Fields not writable: ${rejected.sort().join(', ')}`)
  const status = body.status === undefined ? 'pending' : body.status
  if (typeof status !== 'string' || !ENDING_STATUSES.has(status)) {
    return badRequest(`A release ends as one of: ${[...ENDING_STATUSES].join(', ')}`)
  }
  const ending: Ending = { status }
  for (const field of ENDING_TEXT_FIELDS) {
    const value = body[field]
    if (value === undefined) continue
    if (typeof value !== 'string') return badRequest(`${field} must be a string`)
    ending[field] = value
  }
  if (body.fileChanges !== undefined) {
    if (!Array.isArray(body.fileChanges)) return badRequest('fileChanges must be an array')
    ending.fileChanges = body.fileChanges as Prisma.InputJsonValue
  }
  return ending
}

// POST - take the item for a CodeFix session
export async function POST(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const asked = await holderRequest(request, id)
    if (asked instanceof NextResponse) return asked
    const installing = await coreOperationResponse()
    if (installing) return installing
    const now = new Date()
    const claimed = await prisma.remediation.updateMany({
      where: {
        id,
        projectId: asked.projectId,
        OR: [
          { status: { not: 'in_progress' } },
          // In progress with no heartbeat: set before claims existed, or by a plain PUT.
          { agentHeartbeatAt: null },
          { agentHeartbeatAt: { lt: new Date(now.getTime() - CLAIM_STALE_MS) } },
        ],
      },
      data: { status: 'in_progress', agentSessionId: asked.sessionId, agentHeartbeatAt: now, agentNotes: '' },
    })
    if (claimed.count === 0) return conflict(asked, id, 'Another session is fixing this item.', 'codefix_claimed')
    return NextResponse.json({ claimed: true, sessionId: asked.sessionId })
  } catch (error) {
    return internalError(error, 'Could not claim the fix item', { log: 'Claim CodeFix item' })
  }
}

// PATCH - the holder's heartbeat (the running agent only)
export async function PATCH(request: NextRequest, { params }: RouteParams) {
  try {
    const refused = agentOnly(request)
    if (refused) return refused
    const { id } = await params
    const asked = await holderRequest(request, id)
    if (asked instanceof NextResponse) return asked
    const beat = await prisma.remediation.updateMany({
      where: { id, projectId: asked.projectId, status: 'in_progress', agentSessionId: asked.sessionId },
      data: { agentHeartbeatAt: new Date() },
    })
    if (beat.count === 0) return conflict(asked, id, 'This session no longer holds the item.', 'codefix_claim_lost')
    return NextResponse.json({ held: true })
  } catch (error) {
    return internalError(error, 'Could not refresh the fix item claim', { log: 'CodeFix heartbeat' })
  }
}

// DELETE - the holder's release, with the run's ending (the running agent only)
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  try {
    const refused = agentOnly(request)
    if (refused) return refused
    const { id } = await params
    const asked = await holderRequest(request, id)
    if (asked instanceof NextResponse) return asked
    const ending = endingOf(asked.body)
    if (ending instanceof NextResponse) return ending
    const released = await prisma.remediation.updateMany({
      where: { id, projectId: asked.projectId, status: 'in_progress', agentSessionId: asked.sessionId },
      data: {
        ...ending,
        agentHeartbeatAt: null,
        // The session that opened the PR stays named on the item; any other ending frees it.
        agentSessionId: ending.status === 'pr_created' ? asked.sessionId : '',
      },
    })
    if (released.count === 0) {
      return conflict(asked, id, 'This session does not hold the item; nothing was changed.', 'codefix_claim_not_held')
    }
    return NextResponse.json({ released: true })
  } catch (error) {
    return internalError(error, 'Could not release the fix item', { log: 'Release CodeFix item' })
  }
}
