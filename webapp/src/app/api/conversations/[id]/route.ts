import { NextRequest, NextResponse } from 'next/server'
import { internalError, safeErrorCode, upstreamFailure } from '@/lib/routeErrors'
import prisma from '@/lib/prisma'
import { getGraphSession } from '../../graph/neo4j'
import { invalidateCache } from '../../graph/cache'
import { requireEffectiveUser, requireConversationAccess } from '@/lib/access'
import { requireAlso, requirePermission } from '@/lib/authz/guards'
import { readOnlyConversationRefusal, requireConversationRead } from '@/lib/authz/conversationAccess'
import { agentFetch, AgentUnreachableError } from '@/lib/agentFetch'
import { deleteSessionLogs, logsFailure } from '@/lib/logs/orchestratorLogs'
import { isJsonContentType } from '@/lib/jsonBody'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { actorFields, auditActorOf, sessionActor } from '@/lib/auditActor'
import {
  CHAIN_DELETE_QUERY, deleteSessionGraphWithAgentVulnerabilities, liveFixItemFindingIds,
  type AgentVulnerabilityMode, type SessionGraphDeleteOutcome,
} from '@/lib/agentVulnerabilities/sessionDelete'

/** A cleanup step that failed while the conversation itself was deleted. */
interface DeleteWarning {
  step: 'agent_stop' | 'graph_cleanup' | 'log_cleanup'
  code: string
  /** The service's HTTP status, when it answered. */
  status?: number
}

/**
 * The body's `agentVulnerabilities`, `keep` without a body: every caller before the keep-or-delete
 * modal sends none and keeps today's behaviour. A body must be JSON, so a request that is not one
 * cannot choose to delete findings.
 */
async function readAgentVulnerabilityMode(request: NextRequest): Promise<AgentVulnerabilityMode | NextResponse> {
  const text = await request.text()
  if (!text.trim()) return 'keep'
  if (!isJsonContentType(request.headers.get('content-type'))) {
    return NextResponse.json({ error: 'Content-Type must be application/json' }, { status: 415 })
  }
  let body: unknown
  try {
    body = JSON.parse(text)
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 })
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return NextResponse.json({ error: 'Body must be a JSON object' }, { status: 400 })
  }
  const mode = (body as { agentVulnerabilities?: unknown }).agentVulnerabilities
  if (mode === undefined) return 'keep'
  if (mode !== 'keep' && mode !== 'delete') {
    return NextResponse.json(
      { error: 'agentVulnerabilities must be keep or delete', code: 'invalid_field', field: 'agentVulnerabilities' },
      { status: 400 },
    )
  }
  return mode
}

// GET /api/conversations/[id] - Get conversation with all messages: the author's at agent:chat as before;
// another person's, read-only, when write sharing is in force and step 5.8's rules let them read it.
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params

    const eff = await requireEffectiveUser()
    if (eff instanceof NextResponse) return eff
    const read = await requireConversationRead(request, eff, { id })
    if (read instanceof NextResponse) return read

    const conversation = await prisma.conversation.findUnique({
      where: { id },
      include: {
        messages: {
          orderBy: { sequenceNum: 'asc' },
        },
      },
    })

    if (!conversation) {
      return NextResponse.json(
        { error: 'Conversation not found' },
        { status: 404 }
      )
    }

    return NextResponse.json(read.view ? { ...conversation, access: read.view } : conversation)
  } catch (error) {
    return internalError(error, 'Failed to fetch conversation')
  }
}

// PATCH /api/conversations/[id] - Update conversation metadata
export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params

    const eff = await requireEffectiveUser()
    if (eff instanceof NextResponse) return eff
    const guard = await requireConversationAccess(eff, id)
    if (guard instanceof NextResponse) return guard
    const auth = await requirePermission(request, 'agent:chat', { projectId: guard.conversation.projectId })
    if (auth instanceof NextResponse) return auth
    const readOnly = await readOnlyConversationRefusal(id)
    if (readOnly) return readOnly

    const body = await request.json()

    const allowedFields = ['title', 'status', 'agentRunning', 'currentPhase', 'iterationCount', 'activeSkillId']
    const data: Record<string, unknown> = {}
    for (const field of allowedFields) {
      if (body[field] !== undefined) {
        data[field] = body[field]
      }
    }

    const conversation = await prisma.conversation.update({
      where: { id },
      data,
    })

    return NextResponse.json(conversation)
  } catch (error) {
    return internalError(error, 'Failed to update conversation')
  }
}

// DELETE /api/conversations/[id] - Delete conversation, messages (cascade), and attack chain nodes.
// Body `{agentVulnerabilities: "keep" | "delete"}`, default keep: the agent vulnerabilities the session
// found stay on the board. `delete` also removes the ones only this session evidences and no person
// touched, needs graph:edit, and is audited (agent_vulnerabilities.deleted).
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params

    const eff = await requireEffectiveUser()
    if (eff instanceof NextResponse) return eff
    const guard = await requireConversationAccess(eff, id)
    if (guard instanceof NextResponse) return guard
    const auth = await requirePermission(request, 'agent:chat', { projectId: guard.conversation.projectId })
    if (auth instanceof NextResponse) return auth
    const mode = await readAgentVulnerabilityMode(request)
    if (mode instanceof NextResponse) return mode
    // Deleting findings is a graph edit (M), refused before the run is stopped or anything deleted: a
    // collaborator who may chat (W+A) deletes their session, never the findings it put on the board.
    if (mode === 'delete' && requireAlso(auth, 'graph:edit')) {
      return NextResponse.json(
        { error: 'Only a project manager can delete findings', code: 'findings_delete_forbidden', permission: 'graph:edit' },
        { status: 403 },
      )
    }

    // Fetch conversation to get sessionId (= chain_id in Neo4j)
    const conversation = await prisma.conversation.findUnique({
      where: { id },
      select: { sessionId: true, userId: true, projectId: true },
    })

    if (!conversation) {
      return NextResponse.json({ error: 'Conversation not found' }, { status: 404 })
    }

    // The graph tenant: the project's owner, whose id every chain node carries whoever ran it
    // (step 5.3), from the access the guard read. The agent's run is keyed on its person, the
    // author, so the stop below names them. Without an owner, the author: what it deleted before.
    const tenantUserId = auth.access?.project.userId || conversation.userId

    // STOP the running agent task for this session FIRST. Deleting a conversation
    // used to leave its agent loop running headlessly: it kept iterating and
    // re-MERGEing its AttackChain into Neo4j, so the graph repopulated moments
    // after we cleared it (and it kept burning LLM tokens). Cancelling the task
    // before the graph/DB delete makes the cleanup stick. Best-effort.
    // Each failed step is reported with the success: the agent may still be
    // running, or chain nodes may remain in the graph.
    const warnings: DeleteWarning[] = []
    try {
      const stop = await agentFetch('/agent-session/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user_id: conversation.userId,
          project_id: conversation.projectId,
          session_id: conversation.sessionId,
        }),
      })
      if (!stop.ok) {
        console.error(`Failed to stop agent session before delete (continuing): HTTP ${stop.status}`)
        warnings.push({ step: 'agent_stop', code: 'agent_error', status: stop.status })
      }
    } catch (stopError) {
      console.error('Failed to stop agent session before delete (continuing):', stopError)
      const code = stopError instanceof AgentUnreachableError
        ? upstreamFailure('agent', stopError.cause_, '').body.code
        : safeErrorCode(stopError)
      warnings.push({ step: 'agent_stop', code })
    }

    const chainKey = { chainId: conversation.sessionId, userId: tenantUserId, projectId: conversation.projectId }
    let agentVulnerabilities: SessionGraphDeleteOutcome | null = null
    if (mode === 'delete') {
      // The vulnerabilities and the chain in one graph transaction, so a promotion still queued on the
      // agent's writer lands before it or not at all. A failure stops here, before the logs and the row:
      // best effort would leave the chain orphaned and its vulnerabilities kept, with no chat left to
      // choose "Also delete" from again.
      const actor = auditActorOf(sessionActor(auth.session), auth.effective.userId)
      try {
        const fixItemFindingIds = await liveFixItemFindingIds(conversation.projectId)
        const neo4jSession = getGraphSession()
        try {
          agentVulnerabilities = await deleteSessionGraphWithAgentVulnerabilities(
            neo4jSession, chainKey, fixItemFindingIds,
            // The audit row commits before the graph does: an insert that fails rolls the graph back,
            // so no finding is deleted without its row. The one gap left is the safe one: a graph
            // commit that fails after the row leaves a row for a delete that did not happen.
            async (outcome) => {
              if (outcome.deleted.length === 0) return
              await auditedTransaction(prisma, (tx) => writeAuditTx(tx, {
                ...actorFields(actor),
                projectId: conversation.projectId,
                permission: 'graph:edit',
                action: 'agent_vulnerabilities.deleted',
                targetType: 'conversation',
                targetId: id,
                after: {
                  conversationId: id,
                  deleted: outcome.deleted,
                  keptShared: outcome.keptShared.length,
                  keptProtected: outcome.keptProtected.length,
                },
                source: 'api',
              }))
            },
          )
        } finally {
          await neo4jSession.close()
        }
        invalidateCache(conversation.projectId)
      } catch (graphError) {
        return internalError(graphError, 'Could not delete the session\'s findings: the session is kept, try again', {
          log: 'Failed to delete the session\'s attack chain and agent vulnerabilities (the conversation is kept)',
          extra: { step: 'graph_cleanup', ...(warnings.length ? { warnings } : {}) },
        })
      }
    } else {
      // Delete attack chain nodes from Neo4j (fire-and-forget - don't block on failure)
      try {
        const neo4jSession = getGraphSession()
        try {
          await neo4jSession.run(CHAIN_DELETE_QUERY, chainKey)
        } finally {
          await neo4jSession.close()
        }
        invalidateCache(conversation.projectId)
      } catch (neo4jError) {
        console.error('Failed to delete attack chain nodes from Neo4j (continuing):', neo4jError)
        warnings.push({ step: 'graph_cleanup', code: safeErrorCode(neo4jError) })
      }
    }

    // The session's agent log folder, once its run is stopped above. Best effort like the steps above:
    // a folder left behind names a session with no conversation, which the orphan sweep finds.
    try {
      await deleteSessionLogs(conversation.projectId, conversation.sessionId)
    } catch (logError) {
      console.error('Failed to delete the conversation\'s agent logs (continuing):', logError)
      warnings.push({ step: 'log_cleanup', ...logsFailure(logError) })
    }

    if (!agentVulnerabilities) {
      // Delete conversation + cascaded messages from Postgres
      await prisma.conversation.delete({ where: { id } })
      return NextResponse.json(warnings.length ? { success: true, warnings } : { success: true })
    }

    const outcome = agentVulnerabilities
    // deleteMany: a second delete of the same session, sent while this one ran, may have removed the row
    // first, and what this request was asked to do is then done.
    await prisma.conversation.deleteMany({ where: { id } })
    return NextResponse.json({
      success: true,
      agentVulnerabilities: {
        mode,
        deleted: outcome.deleted.length,
        keptShared: outcome.keptShared.length,
        keptProtected: outcome.keptProtected.length,
      },
      ...(warnings.length ? { warnings } : {}),
    })
  } catch (error) {
    return internalError(error, 'Failed to delete conversation')
  }
}
