import { NextRequest, NextResponse } from 'next/server'
import { rowCap } from '../rowCap'
import { requirePermission } from '@/lib/authz/guards'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { notMuted } from '@/lib/graphMute'
import { reportCountable } from '@/lib/triage/reportable'
import { internalError } from '@/lib/routeErrors'

function toNum(val: unknown): number | null {
  if (val == null) return null
  if (typeof val === 'object' && 'low' in val) return (val as { low: number }).low
  return typeof val === 'number' ? val : null
}

// Red-zone lens over the injection point scan (graph_db/mixins/recon/injection_point_mixin.py).
//
// `leads`: its Vulnerability nodes, the findings it proves included. A pending lead IS
// listed: the deliverables (report, Insights) hide it until the agent proves it, so this
// is where a person sees it.
// `formTests`: every page that received a POST from the scan, for the target's owner to
// clean up. A muted Endpoint stays in it: the requests were sent all the same.
export async function GET(request: NextRequest) {
  const projectId = request.nextUrl.searchParams.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }

  const session = getGraphSession()
  try {
    const result = await session.run(
      `MATCH (v:Vulnerability {project_id: $pid, source: 'injection_point_scan'})
       WHERE ${notMuted('v')} AND ${reportCountable('v')}
       OPTIONAL MATCH (v)-[:AFFECTS_PARAMETER]->(:Parameter)<-[:AFFECTS_PARAMETER]-(n:Vulnerability {project_id: $pid, source: 'nuclei'})
         WHERE ${notMuted('n')} AND ${reportCountable('n')}
       WITH v, collect(DISTINCT coalesce(n.template_id, n.name)) AS nuclei
       RETURN toString(id(v))                AS nodeId,
              coalesce(v.host, '')           AS host,
              coalesce(v.path, '')           AS path,
              v.matched_at                   AS url,
              v.injection_class              AS injectionClass,
              v.injection_engine             AS engine,
              v.injection_proof              AS proof,
              v.injection_field              AS field,
              v.injection_position           AS position,
              v.injection_where              AS place,
              v.injection_subtype            AS subtype,
              v.injection_payload            AS payload,
              v.injection_jev_fetch          AS jevFetch,
              v.http_method                  AS method,
              v.severity                     AS severity,
              v.confidence                   AS confidence,
              CASE WHEN NOT coalesce(v.needs_agent_confirmation, false) THEN 'finding'
                   WHEN EXISTS { (:ChainFinding)-[:CONFIRMS]->(v) } THEN 'confirmed'
                   ELSE 'pending' END       AS status,
              v.evidence_snippet             AS evidenceSnippet,
              nuclei                         AS nuclei,
              v.updated_at                   AS updatedAt
       ORDER BY CASE status WHEN 'pending' THEN 1 ELSE 0 END, v.confidence DESC, v.path, v.injection_field
       LIMIT ${rowCap()}`,
      { pid: projectId }
    )

    const posted = await session.run(
      `MATCH (e:Endpoint {project_id: $pid})
       WHERE e.injection_posts_sent IS NOT NULL
       RETURN toString(id(e))                AS nodeId,
              coalesce(e.baseurl, '')        AS baseUrl,
              e.path                         AS path,
              e.injection_posts_sent         AS postsSent,
              e.injection_posts_first_at     AS firstAt,
              e.injection_posts_last_at      AS updatedAt
       ORDER BY baseUrl, path
       LIMIT ${rowCap()}`,
      { pid: projectId }
    )

    const leads = result.records.map(r => ({
      nodeId: (r.get('nodeId') as string | null) ?? null,
      host: r.get('host') as string,
      path: r.get('path') as string,
      url: r.get('url') as string | null,
      injectionClass: r.get('injectionClass') as string | null,
      engine: r.get('engine') as string | null,
      proof: r.get('proof') as string | null,
      field: r.get('field') as string | null,
      position: r.get('position') as string | null,
      place: r.get('place') as string | null,
      subtype: r.get('subtype') as string | null,
      payload: r.get('payload') as string | null,
      jevFetch: toNum(r.get('jevFetch')),
      method: r.get('method') as string | null,
      severity: r.get('severity') as string | null,
      confidence: toNum(r.get('confidence')),
      status: r.get('status') as 'pending' | 'confirmed' | 'finding',
      evidenceSnippet: r.get('evidenceSnippet') as string | null,
      // One cell: the filters and the exports read flat values.
      nuclei: ((r.get('nuclei') as unknown[] | null) ?? []).filter((v): v is string => typeof v === 'string').join(', '),
      updatedAt: r.get('updatedAt') ?? null,
    }))

    const formTests = posted.records.map(r => ({
      nodeId: (r.get('nodeId') as string | null) ?? null,
      baseUrl: r.get('baseUrl') as string,
      path: r.get('path') as string | null,
      postsSent: toNum(r.get('postsSent')),
      firstAt: r.get('firstAt') as string | null,
      updatedAt: r.get('updatedAt') ?? null,
    }))

    const pending = leads.filter(r => r.status === 'pending').length
    return NextResponse.json({
      sheets: { leads, formTests },
      meta: { totalRows: leads.length, pending, formTests: formTests.length },
    })
  } catch (error) {
    return internalError(error, 'Query failed', { log: 'Red-zone injectionPoints error' })
  } finally {
    await session.close()
  }
}
