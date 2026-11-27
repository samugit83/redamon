import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { logId, parseContentRange } from '@/lib/logs/ids'
import { logReader, readableAgentSession } from '@/lib/logs/joins'
import { invalidLogId, logNotFound, logsErrorResponse, openLogContent } from '@/lib/logs/orchestratorLogs'
import { LOG_NEXT_OFFSET_HEADER } from '@/lib/logs/types'

export const runtime = 'nodejs'
export const maxDuration = 900

interface RouteParams {
  params: Promise<{ id: string; group: string; stem: string }>
}

const FAILED = 'Could not read the log'
const OFFSET = /^\d{1,16}$/

/**
 * GET /api/projects/[id]/logs/[group]/[stem] (`?tail=N` | `?offset=&limit=`, LOGS_MANAGEMENT §7.1):
 * the log's text, as `text/plain` with `nosniff` (a log quotes target pages and tool output, which
 * must never render as HTML on this origin), and `X-Log-Next-Offset` where the text ends.
 * `logs:read` (R*) on the project; an agent entry only for a chat the caller may read, else the
 * same 404 as an entry that does not exist.
 */
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId, group, stem } = await params
    const auth = await requirePermission(request, 'logs:read', { projectId })
    if (auth instanceof NextResponse) return auth
    const id = logId(group, stem)
    if (!id) return invalidLogId()
    const range = parseContentRange(request.nextUrl.searchParams)
    if ('invalid' in range) {
      return NextResponse.json(
        { error: `${range.invalid} is out of range: tail 1-5000 alone, or offset from 0 and limit 1 byte to 2 MB`, code: 'invalid_request', field: range.invalid },
        { status: 400 },
      )
    }
    if (id.group === 'agent' && !(await readableAgentSession(logReader(auth, projectId), id.stem))) return logNotFound()

    let upstream: Response
    try {
      upstream = await openLogContent(projectId, id.group, id.stem, range, request.signal)
    } catch (err) {
      return logsErrorResponse(err, FAILED)
    }
    const headers = new Headers({
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    })
    const next = upstream.headers.get(LOG_NEXT_OFFSET_HEADER)
    if (next && OFFSET.test(next)) headers.set(LOG_NEXT_OFFSET_HEADER, next)
    return new NextResponse(upstream.body, { status: 200, headers })
  } catch (err) {
    return internalError(err, FAILED)
  }
}
