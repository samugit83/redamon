import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { actorFields, auditActorOf, sessionActor } from '@/lib/auditActor'
import { requirePermission } from '@/lib/authz/guards'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { internalError } from '@/lib/routeErrors'
import { parseLogId, requestedIds } from '@/lib/logs/ids'
import { logReader, presentEntries, readableEntries } from '@/lib/logs/joins'
import {
  deleteLogEntries, listProjectLogs, logsErrorResponse, type OrchestratorLogEntry, type OrchestratorLogList,
} from '@/lib/logs/orchestratorLogs'
import { MAX_LOG_IDS, type LogRefusal, type LogsDeleteResult, type ProjectLogs } from '@/lib/logs/types'

interface RouteParams {
  params: Promise<{ id: string }>
}

const LIST_FAILED = 'Could not list the project logs'
const DELETE_FAILED = 'Could not delete the project logs'

/**
 * GET /api/projects/[id]/logs (LOGS_MANAGEMENT §7.1): the project's saved logs the caller may read,
 * as `ProjectLogs`. `logs:read` (R*) on the project; every scan, triage and CodeFix entry, and the
 * agent entries of the chats the caller may read (lib/logs/joins.ts), with their display joins.
 */
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId } = await params
    const auth = await requirePermission(request, 'logs:read', { projectId })
    if (auth instanceof NextResponse) return auth
    const reader = logReader(auth, projectId)
    let list: OrchestratorLogList
    try {
      list = await listProjectLogs(projectId)
    } catch (err) {
      return logsErrorResponse(err, LIST_FAILED)
    }
    const entries = await presentEntries(reader, await readableEntries(reader, list.entries))
    const body: ProjectLogs = { projectId, available: list.available, usageBytes: list.usageBytes, entries }
    return NextResponse.json(body, { headers: { 'Cache-Control': 'no-store' } })
  } catch (err) {
    return internalError(err, LIST_FAILED)
  }
}

/**
 * DELETE /api/projects/[id]/logs `{ids: ["<group>/<stem>", ...]}` (1-500): `LogsDeleteResult`.
 * `logs:delete` (M) on the project, same-origin JSON. Only ids the caller can list are sent; any
 * other is refused `not_found` (an agent entry the caller may not read looks exactly like one that
 * does not exist), a malformed one `invalid_id`, a chat whose agent run is going on `log_in_use`
 * (409 when that refuses every id). The audit row (`project.logs.delete`) is written first: the
 * orchestrator's delete cannot be rolled back, so a row that failed means nothing is deleted, and a
 * transport failure after it leaves a row naming ids the next list may still show. The
 * orchestrator's own refusals come back as they are.
 */
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId } = await params
    const auth = await requirePermission(request, 'logs:delete', { projectId })
    if (auth instanceof NextResponse) return auth
    if (!sameOrigin(request)) return crossOriginResponse(request)
    const parsed = await readJsonBody(request)
    if (parsed instanceof NextResponse) return parsed
    const ids = requestedIds(parsed.body.ids)
    if (!ids) {
      return NextResponse.json(
        { error: `ids must be a list of 1 to ${MAX_LOG_IDS} log ids`, code: 'invalid_request', field: 'ids' },
        { status: 400 },
      )
    }

    const reader = logReader(auth, projectId)
    let list: OrchestratorLogList
    try {
      list = await listProjectLogs(projectId)
    } catch (err) {
      return logsErrorResponse(err, DELETE_FAILED)
    }
    const readable = await readableEntries(reader, list.entries)
    const listed = new Map(readable.entries.map((e) => [e.id, e]))
    const send: OrchestratorLogEntry[] = []
    const refused: LogRefusal[] = []
    for (const raw of ids) {
      const id = parseLogId(raw)
      const entry = id ? listed.get(id.id) : undefined
      if (!id) refused.push({ id: raw, reason: 'invalid_id' })
      else if (!entry) refused.push({ id: id.id, reason: 'not_found' })
      else if (entry.group === 'agent' && readable.sessions.get(entry.stem)?.agentRunning) refused.push({ id: id.id, reason: 'log_in_use' })
      else send.push(entry)
    }
    if (send.length === 0) {
      if (refused.every((r) => r.reason === 'log_in_use')) {
        return NextResponse.json(
          { error: 'These chats are still running: stop the agent before deleting their logs.', code: 'log_in_use', refused },
          { status: 409 },
        )
      }
      const none: LogsDeleteResult = { deleted: [], refused }
      return NextResponse.json(none)
    }

    const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
    const before = {
      ids: send.map((e) => e.id),
      groups: [...new Set(send.map((e) => e.group))].sort(),
      bytes: send.reduce((total, e) => total + e.bytes, 0),
    }
    await auditedTransaction(prisma, async (tx) => writeAuditTx(tx, {
      ...actorFields(actor),
      projectId,
      permission: auth.permission,
      action: 'project.logs.delete',
      targetType: 'project',
      targetId: projectId,
      before,
      source: 'api',
    }))

    let done: LogsDeleteResult
    try {
      done = await deleteLogEntries(projectId, before.ids)
    } catch (err) {
      return logsErrorResponse(err, DELETE_FAILED)
    }
    const body: LogsDeleteResult = { deleted: done.deleted, refused: [...refused, ...done.refused] }
    return NextResponse.json(body)
  } catch (err) {
    return internalError(err, DELETE_FAILED)
  }
}
