import { NextRequest, NextResponse } from 'next/server'
import { rowCap } from '../rowCap'
import { requirePermission } from '@/lib/authz/guards'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { agentCandidateConfirmedOrNA, notMuted } from '@/lib/graphMute'
import { reportCountable } from '@/lib/triage/reportable'
import { internalError } from '@/lib/routeErrors'

function toNum(val: unknown): number {
  if (val && typeof val === 'object' && 'low' in val) return (val as { low: number }).low
  return typeof val === 'number' ? val : 0
}

export async function GET(request: NextRequest) {
  const projectId = request.nextUrl.searchParams.get('projectId')
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!projectId) {
    return NextResponse.json({ error: 'projectId is required' }, { status: 400 })
  }

  const session = getGraphSession()
  try {
    // Row = one (Parameter) that is either flagged injectable, OR reached by a DAST Vulnerability
    // via AFFECTS_PARAMETER. Join back to Endpoint + BaseURL + Subdomain for context.
    // An injection point lead links to its Parameter before anyone proved it, so an
    // unproven one is left out: this table says "injectable".
    const result = await session.run(
      `MATCH (p:Parameter {project_id: $pid})
       OPTIONAL MATCH (ep:Endpoint)-[:HAS_PARAMETER]->(p)
       OPTIONAL MATCH (bu:BaseURL)-[:HAS_ENDPOINT]->(ep)
       OPTIONAL MATCH (sd:Subdomain)-[:HAS_BASE_URL]->(bu)
       OPTIONAL MATCH (v:Vulnerability)-[:AFFECTS_PARAMETER]->(p)
         WHERE ${notMuted('v')} AND ${reportCountable('v')} AND ${agentCandidateConfirmedOrNA('v')}
       WITH p, ep, bu, sd, collect(DISTINCT v) AS vulns
       WHERE p.is_injectable = true OR size(vulns) > 0
       UNWIND (CASE WHEN size(vulns) = 0 THEN [null] ELSE vulns END) AS v
       RETURN toString(id(coalesce(v, p)))            AS nodeId,
              p.name                                  AS paramName,
              p.position                              AS position,
              p.endpoint_path                         AS endpointPath,
              p.baseurl                               AS paramBaseUrl,
              coalesce(p.sample_value, head(p.sample_values)) AS sampleValue,
              p.is_injectable                         AS isInjectable,
              p.type                                  AS paramType,
              p.category                              AS paramCategory,
              ep.method                               AS endpointMethod,
              coalesce(ep.unmasked_url, ep.full_url)  AS endpointFullUrl,
              ep.category                             AS endpointCategory,
              bu.url                                  AS baseUrl,
              sd.name                                 AS subdomain,
              v.id                                    AS vulnId,
              v.template_id                           AS templateId,
              v.name                                  AS vulnName,
              v.severity                              AS vulnSeverity,
              v.source                                AS vulnSource,
              coalesce(v.matcher_name, v.injection_proof) AS matcherName,
              v.extractor_name                        AS extractorName,
              coalesce(v.fuzzing_method,
                       CASE WHEN v.source = 'injection_point_scan' THEN v.http_method END) AS fuzzingMethod,
              coalesce(v.fuzzing_position, v.injection_position) AS fuzzingPosition,
              coalesce(v.unmasked_url, v.matched_at, v.url) AS matchedAt,
              v.cvss_score                            AS cvssScore,
              coalesce(v.updated_at, p.updated_at)    AS updatedAt
       ORDER BY
         CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
           WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         p.is_injectable DESC
       LIMIT ${rowCap()}`,
      { pid: projectId }
    )

    const rows = result.records.map(r => ({
      nodeId: (r.get('nodeId') as string | null) ?? null,
      paramName: (r.get('paramName') as string) || '',
      position: (r.get('position') as string) || 'query',
      endpointPath: r.get('endpointPath') as string | null,
      paramBaseUrl: r.get('paramBaseUrl') as string | null,
      sampleValue: r.get('sampleValue') as string | null,
      isInjectable: (r.get('isInjectable') as boolean | null) ?? false,
      paramType: r.get('paramType') as string | null,
      paramCategory: r.get('paramCategory') as string | null,
      endpointMethod: r.get('endpointMethod') as string | null,
      endpointFullUrl: r.get('endpointFullUrl') as string | null,
      endpointCategory: r.get('endpointCategory') as string | null,
      baseUrl: r.get('baseUrl') as string | null,
      subdomain: r.get('subdomain') as string | null,
      vulnId: r.get('vulnId') as string | null,
      templateId: r.get('templateId') as string | null,
      vulnName: r.get('vulnName') as string | null,
      vulnSeverity: r.get('vulnSeverity') as string | null,
      vulnSource: r.get('vulnSource') as string | null,
      matcherName: r.get('matcherName') as string | null,
      extractorName: r.get('extractorName') as string | null,
      fuzzingMethod: r.get('fuzzingMethod') as string | null,
      fuzzingPosition: r.get('fuzzingPosition') as string | null,
      matchedAt: r.get('matchedAt') as string | null,
      // A score stored as INTEGER arrives as a driver Integer, not a number, and
      // CvssCell calls .toFixed() on it.
      cvssScore: r.get('cvssScore') != null ? toNum(r.get('cvssScore')) : null,
      updatedAt: r.get('updatedAt') ?? null,
    }))

    const injectableCount = rows.filter(r => r.isInjectable).length
    const withVulnCount = rows.filter(r => r.vulnId).length

    return NextResponse.json({
      rows,
      meta: {
        totalRows: rows.length,
        injectableCount,
        withVulnCount,
      },
    })
  } catch (error) {
    return internalError(error, 'Query failed', { log: 'Red-zone paramMatrix error' })
  } finally {
    await session.close()
  }
}
