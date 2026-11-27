import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { internalError } from '@/lib/routeErrors'
import { logId } from '@/lib/logs/ids'
import { logReader, readableAgentSession } from '@/lib/logs/joins'
import { invalidLogId, logNotFound, logsErrorResponse, openLogDownload } from '@/lib/logs/orchestratorLogs'
import { safeDownloadName, streamDownload } from '@/app/api/agent/downloadProxy'

export const runtime = 'nodejs'
export const maxDuration = 900

interface RouteParams {
  params: Promise<{ id: string; group: string; stem: string }>
}

const FAILED = 'Could not download the log'

/**
 * GET /api/projects/[id]/logs/[group]/[stem]/download (`?bundle=0|1`, LOGS_MANAGEMENT §7.1): the
 * stored log (`.log`, or `.log.gz` once compressed), or with `bundle=1` a zip of the entry, its
 * redacted detail and its artifacts. Always an attachment with `nosniff`, named here and never by
 * the orchestrator; streamed, never buffered, with no Range support. `logs:read` (R*); an agent
 * entry only for a chat the caller may read, else the same 404 as one that does not exist.
 */
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId, group, stem } = await params
    const auth = await requirePermission(request, 'logs:read', { projectId })
    if (auth instanceof NextResponse) return auth
    const id = logId(group, stem)
    if (!id) return invalidLogId()
    const bundleParam = request.nextUrl.searchParams.get('bundle')
    if (bundleParam !== null && !['', '0', '1'].includes(bundleParam)) {
      return NextResponse.json({ error: 'bundle must be 0 or 1', code: 'invalid_request', field: 'bundle' }, { status: 400 })
    }
    const bundle = bundleParam === '1'
    if (id.group === 'agent' && !(await readableAgentSession(logReader(auth, projectId), id.stem))) return logNotFound()

    let upstream: Response
    try {
      upstream = await openLogDownload(projectId, id.group, id.stem, bundle, request.signal)
    } catch (err) {
      return logsErrorResponse(err, FAILED)
    }
    const gzipped = (upstream.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/gzip')
    const name = bundle ? `${id.group}_${id.stem}.zip` : `${id.stem}.log${gzipped ? '.gz' : ''}`
    const res = streamDownload(upstream, safeDownloadName(name, 'log'))
    res.headers.set('Accept-Ranges', 'none')
    return res
  } catch (err) {
    return internalError(err, FAILED)
  }
}
