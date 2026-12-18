import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { requireEffectiveUser, requireConversationAccessBySession } from '@/lib/access'
import { requirePermission } from '@/lib/authz/guards'
import { readOnlyConversationRefusal } from '@/lib/authz/conversationAccess'
import { chatModelPickRefusal } from '@/lib/authz/chatModelPick'
import { readJsonBody } from '@/lib/jsonBody'
import { withRouteErrors } from '@/lib/routeErrors'

/**
 * PUT /api/conversations/by-session/[sessionId]/model `{agentModel}`: the agent model of this chat
 * alone. The agent reads it at the start of every turn of the chat (the project's settings fetch with
 * ?sessionId=), so the next message, approval or answer of this chat runs on it and no other chat
 * moves. Same-origin JSON from the drawer: a person picks the brain, never the agent's internal key
 * or an MCP token.
 *
 * The chat's author only, on a chat that is not read-only, and the pick as chatModelPickRefusal
 * allows it (Manage, since the run spends the owner's providers; `agent:loop` for Agent in the Loop).
 */
export const PUT = withRouteErrors('Could not change the chat model', async (
  request: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> },
) => {
  const { sessionId } = await params
  const eff = await requireEffectiveUser()
  if (eff instanceof NextResponse) return eff
  const guard = await requireConversationAccessBySession(eff, sessionId)
  if (guard instanceof NextResponse) return guard
  const auth = await requirePermission(request, 'agent:chat', { projectId: guard.conversation.projectId })
  if (auth instanceof NextResponse) return auth
  const readOnly = await readOnlyConversationRefusal(guard.conversation.id)
  if (readOnly) return readOnly

  const parsed = await readJsonBody(request)
  if (parsed instanceof NextResponse) return parsed
  const refused = chatModelPickRefusal(request, auth, parsed.body.agentModel)
  if (refused) return refused
  const agentModel = (parsed.body.agentModel as string).trim()

  const conversation = await prisma.conversation.update({
    where: { id: guard.conversation.id },
    data: { agentModel },
    select: { id: true, sessionId: true, agentModel: true },
  })
  return NextResponse.json(conversation)
})
