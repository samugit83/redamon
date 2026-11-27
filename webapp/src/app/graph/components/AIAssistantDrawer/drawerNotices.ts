/**
 * The texts the chat drawer shows for failures that used to pass in silence:
 * a session list or delete that failed, a delete that left its agent running,
 * and a decision clicked while the socket was down.
 */
import type { ConversationAction, ConversationDeleteWarning } from '@/hooks/useConversations'
import type { AgentVulnerabilitiesDeleteResult } from '@/lib/agentVulnerabilities/types'

/** Toast titles for a failed session action; the list's own failure is shown in the history panel. */
export const CONVERSATION_FAILURE_TITLE: Record<Exclude<ConversationAction, 'list'>, string> = {
  create: 'Could not create the session record',
  delete: 'Could not delete the session',
  load: 'Could not open the session',
  update: 'Could not update the session',
  share: 'Could not change the session sharing',
}

function warningText(w: ConversationDeleteWarning): string {
  const cause = [w.code, w.status ? `HTTP ${w.status}` : null].filter(Boolean).join(' · ')
  if (w.step === 'agent_stop') return `its agent could not be stopped and may still be running (${cause})`
  if (w.step === 'log_cleanup') return `its agent logs could not be deleted (${cause})`
  return `its attack-chain nodes could not be removed from the graph (${cause})`
}

/** "Session deleted, but its agent could not be stopped and may still be running (agent_unreachable)." */
export function deleteWarningsText(warnings: ConversationDeleteWarning[]): string {
  return `Session deleted, but ${warnings.map(warningText).join('; ')}.`
}

const vulnerabilities = (n: number) => `${n} ${n === 1 ? 'vulnerability' : 'vulnerabilities'}`

/** The counts of an "Also delete": how many went, and why the others stayed. */
export function agentVulnerabilitiesDeletedText(result: AgentVulnerabilitiesDeleteResult): string {
  const parts = [
    result.deleted > 0
      ? `Session deleted with ${vulnerabilities(result.deleted)} the agent found only there.`
      : 'Session deleted. No vulnerability was deleted.',
  ]
  if (result.keptShared > 0) parts.push(`${vulnerabilities(result.keptShared)} kept: another session also found ${result.keptShared === 1 ? 'it' : 'them'}.`)
  if (result.keptProtected > 0) parts.push(`${vulnerabilities(result.keptProtected)} kept: a person recorded a verdict, a mute or a fix item on ${result.keptProtected === 1 ? 'it' : 'them'}.`)
  return parts.join(' ')
}

export const DECISION_NOT_SENT =
  'Not connected to the agent: your decision was not sent. Wait for the connection to come back, then decide again.'
