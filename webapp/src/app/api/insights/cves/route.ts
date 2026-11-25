import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { internalError, safeErrorCode } from '@/lib/routeErrors'
import { getGraphSession } from '@/app/api/graph/neo4j'
import {
  CVE_FILTERS, buildCvesAnswer, readCveCore, readProofEvidence, readTechHosts, type CveFilter,
} from '@/lib/insights/cves'

const MAX_Q = 120

function nullOnFailure(name: string) {
  return (err: unknown) => {
    console.warn(`[insights] ${name} could not be read (${safeErrorCode(err)})`)
    return null
  }
}

/**
 * GET /api/insights/cves?projectId=&filter=&q=&cursor= - the CVEs & exploits
 * tab (plan §5.3): KPIs, the proof recorded on the target (the findings whose
 * stored tier rule is "proven"), one page of CVE rows graded proven / scanner
 * hit / association only, and the chart series over every CVE. `graph:read`.
 * Every graph read is keyed on the project's owner and the project; the global
 * CVE nodes are reached only through the project's technologies and findings.
 */
export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams
  const projectId = params.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId || !auth.access) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }
  const raw = params.get('filter') ?? 'all'
  const filter: CveFilter = (CVE_FILTERS as readonly string[]).includes(raw) ? (raw as CveFilter) : 'all'
  const q = (params.get('q') ?? '').trim().slice(0, MAX_Q) || null
  const cursor = Math.max(0, Number.parseInt(params.get('cursor') ?? '0', 10) || 0)
  const keys = { pid: projectId, uid: auth.access.project.userId }
  const session = getGraphSession()
  try {
    const core = await readCveCore(session, keys)
    // Where the technologies were seen and the proof list are blocks of their own: null when unreadable.
    const techs = await readTechHosts(session, keys).catch(nullOnFailure('technology hosts'))
    const evidence = await readProofEvidence(session, keys).catch(nullOnFailure('proof evidence'))
    return NextResponse.json(buildCvesAnswer(core, techs, evidence, { filter, q, cursor }))
  } catch (err) {
    return internalError(err, 'The CVE exposure could not be read')
  } finally {
    await session.close()
  }
}
