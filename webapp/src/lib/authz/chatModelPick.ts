import type { NextRequest } from 'next/server'
import { NextResponse } from 'next/server'
import { isLoopModel } from '@/lib/agentInTheLoop'
import { chatModelProblem } from '@/lib/conversationModel'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { requireAlso, requireLevel, type PermissionContext } from '@/lib/authz/guards'

/**
 * Whether the person behind `auth` (a context that checked the chat's project) may pick `model` as
 * the agent model of one of their own chats, or the response that refuses it. The one rule the chat
 * create and the chat model change share:
 *
 * - a same-origin request from the drawer: a person picks the brain, never a token or another site;
 * - a model id, and Agent in the Loop only while its switch is on;
 * - Manage on the project: the run spends the owner's providers, and Manage is the level the drawer's
 *   picker lists the owner's models at (catalogPickRefusal); the owner always reaches it;
 * - Agent in the Loop also needs `agent:loop`.
 */
export function chatModelPickRefusal(
  request: NextRequest,
  auth: PermissionContext,
  model: unknown,
): NextResponse | null {
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const problem = chatModelProblem(model)
  if (problem) {
    return NextResponse.json({ error: problem, code: 'invalid_field', field: 'agentModel' }, { status: 400 })
  }
  const manage = requireLevel(auth, 'M')
  if (manage) return manage
  return isLoopModel(model) ? requireAlso(auth, 'agent:loop') : null
}
