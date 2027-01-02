/**
 * The rules a RoE can set that the agent does not enforce on their own.
 *
 * Every agent-side RoE check is gated on `deriveAgentRoeEnabled`, and the allow
 * flags do not count there: they are off by default, so they would limit every
 * project. A document that only turns an allow flag off therefore configures a
 * rule the agent ignores, and the review and the RoE page say so.
 */
import { deriveAgentRoeEnabled } from '@/lib/engagement'
import { engagementLimitFields } from '@/lib/reconSettings/registry'

export const AGENT_ENFORCEMENT_WARNING =
  'The agent will not enforce the permissions (DoS, social engineering, account lockout) until another limit is set: ' +
  'a rate ceiling, an excluded host, a scanning window, a forbidden tool or category, or a phase ceiling.'

const AGENT_PERMISSION_PREFIXES = ['roeForbidden', 'roeAllow', 'roeMaxSeverityPhase']

/** The engagement-limit keys the agent reads as permissions. */
export function agentPermissionKeys(): string[] {
  return engagementLimitFields()
    .map(f => f.key)
    .filter(k => AGENT_PERMISSION_PREFIXES.some(p => k.startsWith(p)))
}

/**
 * The warning, when `setByDocument` names an agent permission key and the
 * resulting project values leave the agent's RoE gate off; otherwise null.
 */
export function agentEnforcementWarning(
  setByDocument: Iterable<string>,
  resulting: Record<string, unknown>,
): string | null {
  const permissions = new Set(agentPermissionKeys())
  const touches = [...setByDocument].some(k => permissions.has(k))
  if (!touches) return null
  return deriveAgentRoeEnabled(resulting as Parameters<typeof deriveAgentRoeEnabled>[0]) ? null : AGENT_ENFORCEMENT_WARNING
}
