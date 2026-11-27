/**
 * The words and orders every Insights surface shares: the routes bucket by
 * them and the page names them, so a column a route returns and the label the
 * page prints can never come apart.
 */
import { MUTEABLE_FINDING_LABELS } from '@/lib/mcp/findingLabels'
import { DISPOSITIONS, type Disposition } from '@/lib/triage/disposition'

export { DISPOSITIONS, type Disposition }

export const FINDING_LABELS: readonly string[] = MUTEABLE_FINDING_LABELS

export const LABEL_SHORT: Record<string, string> = {
  Vulnerability: 'Vulnerability',
  Secret: 'Web secret',
  JsReconFinding: 'JS Recon',
  MultiscannerFinding: 'Secret scan',
  GithubSecret: 'GitHub secret',
  GithubSensitiveFile: 'GitHub file',
  MalPackageFinding: 'Malicious package',
  ExploitGvm: 'GVM exploit',
}

export const DISPOSITION_TITLE: Record<Disposition, string> = {
  reportable: 'Reportable',
  candidate: 'Candidate',
  info: 'Info',
  excluded: 'Excluded',
}

/** The `source` the RedAmon agent's own findings carry (graph_db/agent_vulnerability.py SOURCE). */
export const AGENT_SOURCE = 'agent'

/**
 * A finding source in words, where the raw value would mislead: `agent` alone
 * reads as "an agent lead" or "an external agent". Every other source shows as
 * stored. Display only: filters and URLs keep the raw value.
 */
export const SOURCE_LABEL: Record<string, string> = {
  [AGENT_SOURCE]: 'RedAmon agent',
}

export function sourceLabel(source: string | null | undefined): string {
  if (!source) return ''
  return SOURCE_LABEL[source] ?? source
}

/** The proof kind of a finding the RedAmon agent itself demonstrated (its stored `agent_proven`). */
export const AGENT_PROOF_KIND = 'RedAmon agent'

/** The board's "Found by" choice (the Priority Board filter of the same name): the agent, or every scanner. */
export const FOUND_BY = ['agent', 'scanners'] as const
export type FoundBy = (typeof FOUND_BY)[number]
export const FOUND_BY_LABEL: Record<FoundBy, string> = { agent: 'The RedAmon agent', scanners: 'Scanners' }

export function foundByOf(source: string | null | undefined): FoundBy {
  return source === AGENT_SOURCE ? 'agent' : 'scanners'
}

/**
 * The findings the counts leave out, in the order the flow buckets them: a
 * muted finding is muted whatever else holds for it, then one a scanner no
 * longer reports, then a lead the agent has yet to confirm. "Leads for the
 * agent", never "agent leads": the agent's own findings are counted, and the
 * two must not read alike.
 */
export const NOT_COUNTED = ['muted', 'stale', 'leads'] as const
export type NotCounted = (typeof NOT_COUNTED)[number]
export const NOT_COUNTED_LABEL: Record<NotCounted, string> = {
  muted: 'Muted',
  stale: 'No longer reported',
  leads: 'Leads for the agent',
}

export const FLOW_TARGETS = [...DISPOSITIONS, ...NOT_COUNTED] as const
export type FlowTarget = (typeof FLOW_TARGETS)[number]

export const TIERS = ['T1', 'T2', 'T3', 'T4'] as const
export type Tier = (typeof TIERS)[number]
export const TIER_NAME: Record<Tier, string> = { T1: 'Act now', T2: 'Act soon', T3: 'Plan', T4: 'Track' }

/** The board's four sections, in their fixed order (triage_mixin `_board_row`). */
export const SECTION_NAMES = ['Ranked', 'Not triaged yet', 'Likely false positive', 'Resolved'] as const

export const DECIDED_BY = ['rules', 'review', 'person'] as const
export type DecidedBy = (typeof DECIDED_BY)[number]

/** score_model / fact_queries: the ChainFinding types that prove a finding (with confidence >= 70). */
export const PROOF_TYPES = [
  'exploit_success', 'access_gained', 'privilege_escalation', 'credential_found', 'vulnerability_confirmed',
] as const
/** score_model.PROOF_MIN_AGENT_CONFIDENCE and AGENT_CONFIDENCE_DEFAULT. */
export const PROOF_MIN_CONFIDENCE = 70
export const PROOF_DEFAULT_CONFIDENCE = 80

/** Evidence grades of a CVE on this target, weakest first: the ordinal ramp's stack order. */
export const GRADES = ['association', 'scanner', 'proven'] as const
export type Grade = (typeof GRADES)[number]

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

/** Secret liveness buckets, in the validated stack order (--chart-sec-*). */
export const SECRET_BUCKETS = ['live', 'no_verdict', 'never_checked', 'format_only', 'rejected'] as const
export type SecretBucket = (typeof SECRET_BUCKETS)[number]

/** Coverage buckets per BaseURL, in the validated stack order (--chart-cov-*). */
export const COVERAGE_BUCKETS = ['complete', 'no_input', 'partial', 'not_scanned', 'failed'] as const

/**
 * "Is this secret live?" over two value sets that disagree, mirroring
 * score_model.finding_state. `unvalidated` on a MultiscannerFinding is a legacy
 * rejection only when `validated_at` is set (checked and dead); without it
 * nobody looked. On a JS Recon Secret it means "no validator" and is never a
 * rejection. A legacy `invalid` is a rejection only when `validation_info`
 * shows a 401 or a format error. Null for a label that carries no validation.
 */
export function secretBucket(
  label: string, status: string | null | undefined, validatedAt?: unknown, validationInfo?: unknown,
): SecretBucket | null {
  const s = (status ?? '').trim().toLowerCase()
  if (label === 'MultiscannerFinding') {
    if (s === 'validated') return 'live'
    if (s === 'rejected' || (s === 'unvalidated' && validatedAt != null && validatedAt !== '')) return 'rejected'
    if (s === 'verify_error') return 'no_verdict'
    return 'never_checked'
  }
  if (label === 'Secret') {
    if (!s) return null
    if (s === 'validated') return 'live'
    if (s === 'rejected' || s === 'format_invalid') return 'rejected'
    if (s === 'format_validated' || s === 'incomplete') return 'format_only'
    if (s === 'unknown' || s === 'error') return 'no_verdict'
    if (s === 'invalid') {
      const info = typeof validationInfo === 'string' ? validationInfo.toLowerCase() : ''
      return /\b401\b|format/.test(info) ? 'rejected' : 'no_verdict'
    }
    return 'never_checked'
  }
  return null
}
