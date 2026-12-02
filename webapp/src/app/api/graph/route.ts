import { NextRequest, NextResponse } from 'next/server'
import { getGraphSession } from './neo4j'
import { readLiveGraph } from './liveRead'
import { getCached, invalidateCache, loadGraph } from './cache'
import { truncateGraph } from './truncate'
import { GRAPH_PERF_DEBUG } from './config'
import { requirePermission } from '@/lib/authz/guards'
import { graphReadView } from '@/lib/authz/graphReadView'
import { withRouteErrors } from '@/lib/routeErrors'
import { REANCHOR_FAILED, reanchorAgentVulnerabilities } from '@/lib/agentVulnReanchor'
import { graphError } from './graphErrors'

/** The recon nodes an agent finding hangs off that DELETE may remove (a
 *  Subdomain or Domain parent cannot be deleted here). */
const AGENT_FINDING_PARENTS: ReadonlySet<string> = new Set(['BaseURL', 'Port', 'IP'])

const NODE_DELETE_REANCHOR_WARNING =
  "The node was deleted, but the RedAmon agent's findings attached to it could not be re-attached " +
  `to the graph (${REANCHOR_FAILED}). They are kept; the next recon run or triage run re-attaches them.`

/** A person waits on the delete, which already committed: past this the agent
 *  finishes the re-anchor on its own and the answer is the same warning. */
const NODE_DELETE_REANCHOR_TIMEOUT_MS = 15_000

/** A Cypher count: a driver Integer, or a plain number from a test double. */
function toCount(value: unknown): number {
  if (typeof value === 'number') return value
  if (value && typeof (value as { toNumber?: unknown }).toNumber === 'function') {
    return (value as { toNumber: () => number }).toNumber()
  }
  const low = (value as { low?: unknown } | null | undefined)?.low
  return typeof low === 'number' ? low : 0
}

// The ownership checks run before the query's try; a Prisma failure there
// would otherwise be Next's empty-bodied 500.
export const GET = withRouteErrors('The graph could not be loaded', async (request: NextRequest) => {
  const searchParams = request.nextUrl.searchParams
  const projectId = searchParams.get('projectId')

  if (!projectId) {
    return NextResponse.json(
      { error: 'projectId is required' },
      { status: 400 }
    )
  }

  // The graph is the project's, whoever reads it: the owner, or someone the project's
  // access admits (a share, oversight). A project the effective user cannot see answers
  // 404 before any read (the impersonation-URL BOLA where an admin simulating X, or any
  // user, reads another user's graph by id).
  const auth = await requirePermission(request, 'graph:read', { projectId })
  if (auth instanceof NextResponse) return auth

  if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:API] GET /api/graph projectId=${projectId}`)

  // Allow clients to bypass server cache (used after pipeline completion
  // to ensure background graph-DB writes are picked up)
  const fresh = searchParams.get('fresh') === '1'
  if (fresh) {
    invalidateCache(projectId)
    if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:API] Fresh request -- cache invalidated for ${projectId}`)
  }

  const ifNoneMatch = request.headers.get('if-none-match')

  // The cache holds the project's graph as read, keyed by the project alone;
  // concurrent misses share one read. What this reader may see of it is decided
  // below, on every request, hit or miss.
  let entry = getCached(projectId)
  if (GRAPH_PERF_DEBUG) {
    console.log(`[GraphPerf:API] Cache ${entry ? `HIT (age=${Date.now() - entry.timestamp}ms)` : 'MISS'} for ${projectId}`)
  }
  if (!entry) {
    try {
      entry = await loadGraph(projectId, async () => {
        // Same read path the version endpoint uses for the CURRENT version
        // (Scan Timeline Section 4.1), including the orphan-chain reconcile.
        const full = await readLiveGraph(projectId)
        // Bound the payload BEFORE it is cached or serialised: the response object,
        // the cached copy and the JSON string are all live at once, so an unbounded
        // graph is held three times over.
        const { nodes, links, info } = truncateGraph(full.nodes, full.links)
        if (info.truncated) {
          console.warn(
            `[Graph] project=${projectId} truncated to ${info.returnedNodes}/${info.totalNodes} nodes ` +
            `(${info.returnedLinks}/${info.totalLinks} links); raise GRAPH_MAX_NODES to change`,
          )
        }
        return { data: { nodes, links }, info }
      })
    } catch (error) {
      return graphError(error, 'The graph query failed', 'Graph query error')
    }
  }

  // The view's ETag names what it leaves out, so a browser holding another
  // reader's view (the owner's, before a share narrowed) never gets a 304.
  const view = graphReadView({ ...entry.data, etag: entry.etag }, auth.access)
  if (ifNoneMatch && ifNoneMatch === `"${view.etag}"`) {
    if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:API] 304 Not Modified -- ETag matched for ${projectId}`)
    return new NextResponse(null, {
      status: 304,
      headers: {
        'ETag': `"${view.etag}"`,
        'Cache-Control': 'private, no-cache',
      },
    })
  }

  // `truncated` only when it is: a truthy `{truncated: false}` object read as
  // partial in `if (data.truncated)`.
  const responseData = JSON.stringify({
    nodes: view.nodes, links: view.links, projectId,
    ...(entry.info?.truncated ? { truncated: entry.info } : {}),
  })
  if (GRAPH_PERF_DEBUG) console.log(`[GraphPerf:API] Response size: ${(responseData.length / 1024).toFixed(1)}KB`)

  return new NextResponse(responseData, {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'ETag': `"${view.etag}"`,
      'Cache-Control': 'private, no-cache',
    },
  })
})

export const DELETE = withRouteErrors('The node could not be deleted', async (request: NextRequest) => {
  const searchParams = request.nextUrl.searchParams
  const nodeId = searchParams.get('nodeId')
  const projectId = searchParams.get('projectId')

  if (!nodeId || !projectId) {
    return NextResponse.json(
      { error: 'nodeId and projectId are required' },
      { status: 400 }
    )
  }

  // Only the project's effective owner may delete its graph nodes.
  const auth = await requirePermission(request, 'graph:edit', { projectId })
  if (auth instanceof NextResponse) return auth

  // The project's owner: the graph tenant every node of the project carries.
  const tenant = auth.access!.project.userId
  const session = getGraphSession()

  let deleted: number
  let orphanedAgentFindings: boolean
  try {
    // Delete any node except Domain and Subdomain (protected). An agent
    // finding itself is deleted like any node, whatever protects it: one
    // deliberate act on one node.
    //
    // The labels and the agent findings this node parented are read in the
    // same statement, before DETACH DELETE takes the parent edges with it.
    const result = await session.run(
      `
      MATCH (n)
      WHERE id(n) = toInteger($nodeId)
        AND n.project_id = $projectId AND n.user_id = $tenant
        AND NOT (n:Domain OR n:Subdomain)
      WITH n, labels(n) AS nodeLabels,
           size([(n)-[:HAS_VULNERABILITY]->(v:Vulnerability)
                 WHERE v.project_id = $projectId AND v.user_id = $tenant
                   AND v.source = 'agent' | v]) AS agentChildren
      DETACH DELETE n
      RETURN count(n) AS deleted, head(collect(nodeLabels)) AS labels, sum(agentChildren) AS agentChildren
      `,
      { nodeId, projectId, tenant }
    )

    const record = result.records[0]
    deleted = toCount(record?.get('deleted'))
    const labels = (record?.get('labels') ?? []) as string[]
    orphanedAgentFindings = toCount(record?.get('agentChildren')) > 0 &&
      labels.some(l => AGENT_FINDING_PARENTS.has(l))
  } catch (error) {
    return graphError(error, 'Delete failed', 'Graph delete error')
  } finally {
    await session.close()
  }

  if (deleted === 0) {
    return NextResponse.json(
      { error: 'Node not found or not deletable' },
      { status: 404 }
    )
  }

  invalidateCache(projectId)

  // The agent findings this node parented have no parent now. Re-attach them
  // (to the host's next recon node on the ladder) rather than wait for the next
  // recon or triage run. The delete already committed, so a failure is a
  // warning, never a failed delete; the findings are kept either way.
  if (orphanedAgentFindings) {
    const reanchor = await reanchorAgentVulnerabilities(projectId, tenant, NODE_DELETE_REANCHOR_TIMEOUT_MS)
    if (!reanchor.ok) {
      return NextResponse.json({ success: true, deleted, warnings: [NODE_DELETE_REANCHOR_WARNING] })
    }
  }

  return NextResponse.json({ success: true, deleted })
})

// getNodeName and serializeProperties are now in ./format.ts
