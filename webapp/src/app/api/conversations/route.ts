import { NextRequest, NextResponse } from 'next/server'
import { internalError } from '@/lib/routeErrors'
import prisma from '@/lib/prisma'
import { requirePermission } from '@/lib/authz/guards'
import { conversationListScope } from '@/lib/authz/conversationAccess'
import { CONVERSATION_LIST_LIMIT } from '@/lib/conversationList'
import { chatModelPickRefusal } from '@/lib/authz/chatModelPick'
import { newChatModel } from '@/lib/newChatModel'

// GET /api/conversations?projectId=X: the effective user's own conversations (the client-supplied userId
// is ignored as an auth input) and, with write sharing in force, the others' they may read, each with its
// `access` view (step 5.8, conversationAccess.ts). `&running=1` answers only the rows with an agent running,
// in the same shape: the toolbar's 5 s poll, and what mounts the closed chat drawer for a run. `&id=` or
// `&sessionId=` answers the one row of the list with it, however old: the list answers only its newest
// CONVERSATION_LIST_LIMIT rows, and a reader looking for an older one asks for it by itself.
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url)
    const projectId = searchParams.get('projectId')
    const runningOnly = searchParams.get('running') === '1'
    const id = searchParams.get('id')
    const sessionId = searchParams.get('sessionId')

    if (!projectId) {
      return NextResponse.json(
        { error: 'projectId is required' },
        { status: 400 }
      )
    }

    const auth = await requirePermission(request, 'agent:chat', { projectId })
    const scope = await conversationListScope(request, projectId, auth)
    if (scope instanceof NextResponse) return scope

    // Each narrows the list's own scope, never widens it: the same project, the same rows the person may read.
    const narrowed: Array<typeof scope.where> = []
    if (runningOnly) narrowed.push({ agentRunning: true })
    if (id) narrowed.push({ id })
    if (sessionId) narrowed.push({ sessionId })

    const conversations = await prisma.conversation.findMany({
      where: narrowed.length ? { AND: [scope.where, ...narrowed] } : scope.where,
      orderBy: { updatedAt: 'desc' },
      take: CONVERSATION_LIST_LIMIT,
      select: {
        ...scope.select,
        id: true,
        sessionId: true,
        title: true,
        status: true,
        agentRunning: true,
        currentPhase: true,
        iterationCount: true,
        activeSkillId: true,
        agentModel: true,
        createdAt: true,
        updatedAt: true,
      },
    })

    return NextResponse.json(scope.present(conversations))
  } catch (error) {
    return internalError(error, 'Failed to fetch conversations')
  }
}

// POST /api/conversations - Create a new conversation
export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { projectId, sessionId } = body

    if (!projectId || !sessionId) {
      return NextResponse.json(
        { error: 'projectId and sessionId are required' },
        { status: 400 }
      )
    }

    const auth = await requirePermission(request, 'agent:chat', { projectId })
    if (auth instanceof NextResponse) return auth
    const eff = auth.effective

    // The chat starts on the project's model; a model the person picked in the drawer before the
    // first message is theirs to pick only as a later change would be.
    const projectModel = await newChatModel(projectId)
    let agentModel = projectModel
    if (body.agentModel !== undefined && body.agentModel !== null && body.agentModel !== projectModel) {
      const refused = chatModelPickRefusal(request, auth, body.agentModel)
      if (refused) return refused
      agentModel = (body.agentModel as string).trim()
    }

    // Owner is the effective user, never a client-supplied body value.
    const conversation = await prisma.conversation.create({
      data: { projectId, userId: eff.userId, sessionId, agentModel },
    })

    return NextResponse.json(conversation, { status: 201 })
  } catch (error) {
    return internalError(error, 'Failed to create conversation')
  }
}
