import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { internalError } from '@/lib/routeErrors'
import { parseLogId, requestedIds, type LogId } from '@/lib/logs/ids'
import { logReader, readableAgentSessions } from '@/lib/logs/joins'
import { invalidLogId, logNotFound, logsErrorResponse, openLogsZip } from '@/lib/logs/orchestratorLogs'
import { safeDownloadName, streamDownload } from '@/app/api/agent/downloadProxy'
import { MAX_LOG_IDS } from '@/lib/logs/types'

export const runtime = 'nodejs'
export const maxDuration = 900

interface RouteParams {
  params: Promise<{ id: string }>
}

const FAILED = 'Could not build the logs archive'

/**
 * POST /api/projects/[id]/logs/zip `{ids: ["<group>/<stem>", ...]}` (1-500, LOGS_MANAGEMENT §7.1):
 * one streamed zip of the entries named, as an attachment. A POST only to carry the ids: it writes
 * nothing, at the downloads' own `logs:read` (R*), same-origin JSON. The readable set is rebuilt
 * with the list's own predicate: an agent entry of a chat the caller may not read, like an entry that
 * does not exist, fails the whole request with 404 before any byte is sent.
 */
export async function POST(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId } = await params
    const auth = await requirePermission(request, 'logs:read', { projectId })
    if (auth instanceof NextResponse) return auth
    if (!sameOrigin(request)) return crossOriginResponse(request)
    const parsed = await readJsonBody(request)
    if (parsed instanceof NextResponse) return parsed
    const raw = requestedIds(parsed.body.ids)
    if (!raw) {
      return NextResponse.json(
        { error: `ids must be a list of 1 to ${MAX_LOG_IDS} log ids`, code: 'invalid_request', field: 'ids' },
        { status: 400 },
      )
    }
    const ids: LogId[] = []
    for (const r of raw) {
      const id = parseLogId(r)
      if (!id) return invalidLogId()
      ids.push(id)
    }
    const agentStems = ids.filter((id) => id.group === 'agent').map((id) => id.stem)
    if (agentStems.length > 0) {
      const readable = await readableAgentSessions(logReader(auth, projectId), agentStems)
      if (agentStems.some((stem) => !readable.has(stem))) return logNotFound()
    }

    let upstream: Response
    try {
      upstream = await openLogsZip(projectId, ids.map((id) => id.id), request.signal)
    } catch (err) {
      return logsErrorResponse(err, FAILED)
    }
    const res = streamDownload(upstream, safeDownloadName(`logs_${projectId}.zip`, 'logs.zip'))
    res.headers.set('Accept-Ranges', 'none')
    return res
  } catch (err) {
    return internalError(err, FAILED)
  }
}
