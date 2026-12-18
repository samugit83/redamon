/**
 * Each chat's own agent model (Conversation.agentModel). A chat takes its project's model when it
 * is created, then only its author changes it, in the drawer: one chat's pick never moves another,
 * and the project's model is only what the next new chat starts with. The model id also picks the
 * provider (its prefix routes it), so a chat on `loop/mcp` and one on an API-key model can run side
 * by side in the same project.
 *
 * Safe to import in client components: only `chatModelProblem` reads the environment (through
 * `agentInTheLoopEnabled`), and it is called by server routes only.
 */
import { agentInTheLoopEnabled, isLoopModel } from '@/lib/agentInTheLoop'

/** The longest model id a chat stores: provider model ids are far shorter. */
export const CHAT_MODEL_MAX_LENGTH = 200

const UNSAFE_MODEL_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/

/**
 * The model a chat runs on: its own, else its project's (a chat row from before the column, or one
 * the drawer has not created yet).
 */
export function chatModel(
  conversationModel: string | null | undefined,
  projectModel: string | null | undefined,
): string {
  return conversationModel || projectModel || ''
}

/** Why `value` cannot be stored as a chat's model, or null. Server routes only. */
export function chatModelProblem(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return 'agentModel must be a model id.'
  if (value.length > CHAT_MODEL_MAX_LENGTH || UNSAFE_MODEL_CHARS.test(value)) return 'agentModel is not a model id.'
  if (isLoopModel(value) && !agentInTheLoopEnabled()) return 'Agent in the Loop is turned off on this deployment.'
  return null
}
