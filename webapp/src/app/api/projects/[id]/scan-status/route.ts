import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { orchestratorFetch } from '@/lib/orchestrator'
import { reconcileRunScanJobs, reconcileScanJobStatus } from '@/lib/scanTimeline'
import { internalError, readUpstreamBody, safeErrorCode, upstreamFailure } from '@/lib/routeErrors'
import {
  SCAN_STATUS_KINDS,
  SCAN_STATUS_UNAVAILABLE,
  type ScanPartFailure,
  type ScanStatusAnswer,
  type ScanStatusKind,
  type ScanStatusPart,
} from '@/lib/scanStatus'

const RECON_ORCHESTRATOR_URL = process.env.RECON_ORCHESTRATOR_URL || 'http://localhost:8010'

interface RouteParams {
  params: Promise<{ id: string }>
}

const statusOf = (data: unknown) => (data as { status?: string } | null)?.status
const runsOf = (data: unknown) => (data as { runs?: unknown } | null)?.runs

/**
 * Each scanner's existing orchestrator status endpoint, and the Scan Timeline bookkeeping its own
 * status route does with the answer: that route is no longer polled, so this one keeps the history
 * rows closing when a scan ends.
 */
const SCANNERS: Record<ScanStatusKind, { path: (id: string) => string; reconcile: (id: string, data: unknown) => Promise<void> }> = {
  recon: { path: id => `recon/${id}/status`, reconcile: (id, d) => reconcileScanJobStatus(id, statusOf(d)) },
  partialRecon: { path: id => `recon/${id}/partial/all`, reconcile: (id, d) => reconcileRunScanJobs(id, 'partial_recon', runsOf(d)) },
  gvm: { path: id => `gvm/${id}/status`, reconcile: (id, d) => reconcileScanJobStatus(id, statusOf(d), { kind: 'gvm' }) },
  githubHunt: { path: id => `github-hunt/${id}/status`, reconcile: (id, d) => reconcileScanJobStatus(id, statusOf(d), { kind: 'github_hunt' }) },
  // Run-granular: closing "the project's open job" would end only the newest of N parallel sources.
  trufflehog: { path: id => `trufflehog/${id}/all`, reconcile: (id, d) => reconcileRunScanJobs(id, 'trufflehog', runsOf(d)) },
  supplyChain: { path: id => `supply-chain/${id}/status`, reconcile: (id, d) => reconcileScanJobStatus(id, statusOf(d), { kind: 'supply_chain' }) },
}

const failed = (error: ScanPartFailure): ScanStatusPart<never> => ({ data: null, error })

/**
 * One scanner's part, failing the way its own status route fails: an orchestrator that never
 * answered is 503/504 with the errno, one that answered an error keeps its code and status. The
 * sentence is always the fixed one; the orchestrator's text is not forwarded.
 */
async function readPart(projectId: string, kind: ScanStatusKind): Promise<ScanStatusPart<unknown>> {
  const message = SCAN_STATUS_UNAVAILABLE[kind]
  const { path, reconcile } = SCANNERS[kind]
  let response: Response
  try {
    response = await orchestratorFetch(`${RECON_ORCHESTRATOR_URL}/${path(encodeURIComponent(projectId))}`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
    })
  } catch (err) {
    console.error(`${message}:`, err)
    const failure = upstreamFailure('orchestrator', err, message)
    return failed({ ...failure.body, status: failure.status })
  }
  if (!response.ok) {
    const body = await readUpstreamBody(response)
    return failed({
      error: message,
      code: body.code ?? 'orchestrator_error',
      status: response.status >= 500 ? 502 : response.status,
      upstreamStatus: response.status,
    })
  }
  let data: unknown
  try {
    data = await response.json()
  } catch (err) {
    console.error(`${message}:`, err)
    return failed({ error: message, code: safeErrorCode(err), status: 500 })
  }
  await reconcile(projectId, data)
  return { data, error: null }
}

/**
 * GET /api/projects/[id]/scan-status: every scanner's status in one answer, for the pages that
 * show them all (/graph, the project settings). The same permission as each scanner's own status
 * route (recon:read), asked once; a project the caller cannot see answers 404 like a missing one.
 * The scanners are read in parallel, and one that fails is marked failed in its part: the others
 * still answer.
 */
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id: projectId } = await params
    const auth = await requirePermission(request, 'recon:read', { projectId })
    if (auth instanceof NextResponse) return auth

    const settled = await Promise.allSettled(SCAN_STATUS_KINDS.map(kind => readPart(projectId, kind)))
    const answer = Object.fromEntries(SCAN_STATUS_KINDS.map((kind, i) => {
      const result = settled[i]
      if (result.status === 'fulfilled') return [kind, result.value]
      console.error(`${SCAN_STATUS_UNAVAILABLE[kind]}:`, result.reason)
      return [kind, failed({ error: SCAN_STATUS_UNAVAILABLE[kind], code: safeErrorCode(result.reason), status: 500 })]
    })) as unknown as ScanStatusAnswer
    return NextResponse.json(answer)
  } catch (error) {
    return internalError(error, 'Failed to get scan status')
  }
}
