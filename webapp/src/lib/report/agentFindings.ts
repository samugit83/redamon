/**
 * The RedAmon agent's own findings (`Vulnerability {source: 'agent'}`) as the
 * report reads them: the status words Section 5 and Appendix D share, the
 * summary the narratives and the stored metrics carry, and the de-duplicated
 * "Confirmed Exploits" count.
 *
 * A demonstrated agent finding and the chain exploit success that demonstrated
 * it are one exploit, and so are a GVM exploit and the chain success that
 * confirms it: each is counted once, never twice, and left out only where a
 * person dismissed (or a run resolved) the finding the success is tied to.
 *
 * Nothing here reads evidence or step content: a report is one file every
 * `reports:read` holder opens, and the agent table prints names and places only.
 */
import type { ExploitSuccess, VulnFinding } from './reportData'
import { MUTED_LABEL } from '@/lib/graphMute'
import { isReportCountable } from '@/lib/triage/reportable'

export const AGENT_SOURCE = 'agent'

/** Section 5's group name and the Source column's word: never "DAST", whatever the finding's parent. */
export const AGENT_FINDING_SOURCE = 'RedAmon agent'

export const AGENT_STATUSES = ['demonstrated', 'person_confirmed', 'candidate'] as const
export type AgentFindingStatus = (typeof AGENT_STATUSES)[number]

export const AGENT_STATUS_LABELS: Record<AgentFindingStatus, string> = {
  demonstrated: 'Demonstrated',
  person_confirmed: 'Confirmed by a person',
  candidate: 'Candidate',
}

/** Appendix D: the meaning of each status word Section 5 prints. */
export const AGENT_STATUS_MEANINGS: Record<AgentFindingStatus, string> = {
  demonstrated: 'The RedAmon agent demonstrated it: an exploit, access gained or a recovered credential, '
    + 'at confidence 70 or more, from a step that succeeded.',
  person_confirmed: 'The agent reported it without demonstrating it, and a person marked it real on the Priority Board.',
  candidate: 'The agent reported it, but nothing demonstrated it and no person has confirmed it: '
    + 'verify it before acting on it.',
}

/** How many of the agent's findings the narratives' input names one by one. */
export const AGENT_TOP_CAP = 25

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export function isAgentFinding(f: Pick<VulnFinding, 'source'>): boolean {
  return f.source === AGENT_SOURCE
}

/** Demonstrated wins over a person's Real: the stored proof outranks every layer above it. */
export function agentFindingStatus(f: Pick<VulnFinding, 'agentProven' | 'personConfirmed'>): AgentFindingStatus {
  if (f.agentProven === true) return 'demonstrated'
  if (f.personConfirmed === true) return 'person_confirmed'
  return 'candidate'
}

/** The most specific place the finding names: its URL, else its parent, else its host. */
export function agentFindingTarget(f: Pick<VulnFinding, 'matchedAt' | 'target' | 'host'>): string | null {
  return f.matchedAt || f.target || f.host || null
}

export interface AgentVulnerabilitySummary {
  total: number
  /** Demonstrated by the agent itself (`agent_proven`). */
  proven: number
  /** Not demonstrated, but a person clicked Real. */
  personConfirmed: number
  bySeverity: { severity: string; count: number }[]
  top: { name: string; severity: string; status: string; target: string | null; weakness: string | null }[]
}

/**
 * The agent's counted findings, from the report's own finding list, so the
 * numbers equal Section 5's agent subsection: muted, person-judged false
 * positive and resolved findings are already out of it.
 */
export function summarizeAgentVulnerabilities(findings: VulnFinding[]): AgentVulnerabilitySummary {
  const agent = findings.filter(isAgentFinding)
  const bySeverity = new Map<string, number>()
  for (const f of agent) bySeverity.set(f.severity, (bySeverity.get(f.severity) ?? 0) + 1)
  const statusRank = (f: VulnFinding) => AGENT_STATUSES.indexOf(agentFindingStatus(f))
  const top = [...agent]
    .sort((a, b) => statusRank(a) - statusRank(b)
      || (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5))
    .slice(0, AGENT_TOP_CAP)
    .map(f => ({
      name: f.name,
      severity: f.severity,
      status: AGENT_STATUS_LABELS[agentFindingStatus(f)],
      target: agentFindingTarget(f),
      weakness: f.category,
    }))
  return {
    total: agent.length,
    proven: agent.filter(f => agentFindingStatus(f) === 'demonstrated').length,
    personConfirmed: agent.filter(f => agentFindingStatus(f) === 'person_confirmed').length,
    bySeverity: [...bySeverity.entries()]
      .map(([severity, count]) => ({ severity, count }))
      .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5)),
    top,
  }
}

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/

/**
 * A Cypher predicate: the node bound to `v` is the agent's own finding and it
 * demonstrated it (graph_db/agent_vulnerability.py PROVEN_CYPHER).
 */
export function demonstratedAgentFinding(v: string): string {
  if (!IDENTIFIER.test(v)) throw new Error(`not a Cypher identifier: ${v}`)
  return `${v}.source = '${AGENT_SOURCE}' AND coalesce(${v}.agent_proven, false) = true`
}

/**
 * A finding a chain finding is tied to, by EVIDENCES (the agent's own) or
 * CONFIRMS (a scanner's), with what the exploit count reads of it.
 */
export interface ChainTarget {
  rel: string
  labels: string[]
  /** The agent's own finding, demonstrated (`demonstratedAgentFinding`). */
  demonstrated: boolean
  stale: boolean
  triageState: string | null
  triageStatus: string | null
  triageSource: string | null
}

/** One chain finding is tied to a handful of findings; the list is capped, not trusted. */
export const CHAIN_TARGET_CAP = 25

/** The targets of the ChainFinding bound to `f`, one map per edge, for `readChainTargets`. */
export function chainTargetsCypher(f: string): string {
  if (!IDENTIFIER.test(f)) throw new Error(`not a Cypher identifier: ${f}`)
  return `[(${f})-[r:EVIDENCES|CONFIRMS]->(t) | {rel: type(r), labels: labels(t), `
    + `demonstrated: ${demonstratedAgentFinding('t')}, stale: t.stale_since IS NOT NULL, `
    + `triageState: t.triage_state, triageStatus: t.triage_status, triageSource: t.triage_source}][..${CHAIN_TARGET_CAP}]`
}

const textOrNull = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)

export function readChainTargets(raw: unknown): ChainTarget[] {
  if (!Array.isArray(raw)) return []
  return raw.filter((t): t is Record<string, unknown> => !!t && typeof t === 'object').map(t => ({
    rel: String(t.rel ?? ''),
    labels: Array.isArray(t.labels) ? t.labels.filter((l): l is string => typeof l === 'string') : [],
    demonstrated: t.demonstrated === true,
    stale: t.stale === true,
    triageState: textOrNull(t.triageState),
    triageStatus: textOrNull(t.triageStatus),
    triageSource: textOrNull(t.triageSource),
  }))
}

/**
 * The target already accounts for the exploit in "Confirmed Exploits": it IS
 * the exploit there (a demonstrated agent finding, a GVM exploit), or a person
 * dismissed it, a run resolved it or its scanner no longer reports it, so the
 * exploit is dismissed with it. Read with the report's own rules (notMuted,
 * reportCountable), on either edge, so a success confirming a dismissed
 * scanner finding counts no more than one promoted to a dismissed agent finding.
 */
export function heldOrDismissed(t: ChainTarget): boolean {
  if (t.demonstrated || t.labels.includes('ExploitGvm')) return true
  return t.labels.includes(MUTED_LABEL) || t.stale
    || !isReportCountable({ triage_state: t.triageState, triage_status: t.triageStatus, triage_source: t.triageSource })
}

/** An exploit success's flags, from its targets. */
export function successFlags(targets: ChainTarget[]): Pick<ExploitSuccess, 'onBoard' | 'confirms' | 'countedElsewhere'> {
  return {
    onBoard: targets.length > 0,
    confirms: targets.some(t => t.rel === 'CONFIRMS'),
    countedElsewhere: targets.some(heldOrDismissed),
  }
}

/**
 * A chain exploit success that is not already a finding on the board: it
 * promoted to no agent vulnerability and confirms no scanner finding. Only
 * these add to the legacy risk sum, whose other terms count those findings.
 */
export function offBoardExploitSuccesses(successes: ExploitSuccess[]): ExploitSuccess[] {
  return successes.filter(e => e.onBoard !== true)
}

/**
 * Each demonstrated exploit once: GVM exploits, demonstrated agent findings,
 * and every chain exploit success neither of those already holds and no one
 * dismissed (`heldOrDismissed`). A success that confirms a standing scanner
 * finding (nuclei, a secret) is held by neither, so it counts itself.
 */
export function dedupedExploitCount(
  gvmExploits: number, agentProven: number, successes: ExploitSuccess[],
): number {
  return gvmExploits + agentProven + selfCountedExploitSuccesses(successes).length
}

/** The chain exploit successes "Confirmed Exploits" counts as themselves. */
export function selfCountedExploitSuccesses(successes: ExploitSuccess[]): ExploitSuccess[] {
  return successes.filter(e => e.countedElsewhere !== true)
}
