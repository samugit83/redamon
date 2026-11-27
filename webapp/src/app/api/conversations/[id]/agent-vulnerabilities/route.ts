import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { internalError } from '@/lib/routeErrors'
import { getGraphSession } from '../../../graph/neo4j'
import { requireEffectiveUser, requireConversationAccess } from '@/lib/access'
import { requireAlso, requirePermission } from '@/lib/authz/guards'
import { liveFixItemFindingIds, previewSessionAgentVulnerabilities } from '@/lib/agentVulnerabilities/sessionDelete'

/**
 * GET /api/conversations/[id]/agent-vulnerabilities: what the keep-or-delete modal shows before a
 * session is deleted. The agent vulnerabilities the session evidences, split into shared (another
 * session also found them), protected (a person's mute, verdict or fix item) and deletable, with up
 * to 50 deletable rows; the chain's size; and `canDeleteFindings`, whether the caller holds
 * graph:edit, which "Also delete" needs (the DELETE checks it again).
 *
 * The delete's guards: the author only (anyone else gets the conversation guard's 404) with agent:chat on
 * the project. The graph reads key on the project's owner, the tenant, whoever ran the chat. The rows carry
 * id, name, severity and host only, all readable at Read and none of them step content.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  try {
    const { id } = await params

    const eff = await requireEffectiveUser()
    if (eff instanceof NextResponse) return eff
    const guard = await requireConversationAccess(eff, id)
    if (guard instanceof NextResponse) return guard
    const auth = await requirePermission(request, 'agent:chat', { projectId: guard.conversation.projectId })
    if (auth instanceof NextResponse) return auth

    const conversation = await prisma.conversation.findUnique({
      where: { id },
      select: { sessionId: true, userId: true, projectId: true },
    })
    if (!conversation) {
      return NextResponse.json({ error: 'Conversation not found' }, { status: 404 })
    }

    // The same tenant rule as the DELETE, so the preview counts exactly what the delete would decide on.
    const key = {
      chainId: conversation.sessionId,
      userId: auth.access?.project.userId || conversation.userId,
      projectId: conversation.projectId,
    }
    const fixItemFindingIds = await liveFixItemFindingIds(conversation.projectId)
    const session = getGraphSession({ readOnly: true })
    try {
      const preview = await previewSessionAgentVulnerabilities(session, key, fixItemFindingIds)
      return NextResponse.json({ canDeleteFindings: requireAlso(auth, 'graph:edit') === null, ...preview })
    } finally {
      await session.close()
    }
  } catch (error) {
    return internalError(error, 'Could not read the vulnerabilities the agent found in this session')
  }
}
