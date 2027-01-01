/**
 * Did the RedAmon agent prove this finding? Read live, so the proof counts the
 * moment the agent records it instead of at the next Priority Board run.
 *
 * Two ways, the ones score_model.is_proven accepts from the agent:
 *   - its own finding (`source: 'agent'`) carries `agent_proven: true`;
 *   - a proof-grade ChainFinding CONFIRMS a scanner's finding.
 *
 * The edge is not on the node, so a reader of plain properties needs it
 * computed: the board row carries `agent_proof` (triage_mixin `_AGENT_PROOF`,
 * never stored), and the Node Inspector asks `agentProofInGraph`. A scanner's or
 * a validator's proof is not read here: it still counts at the next run.
 */

/** score_model / fact_queries: the ChainFinding types that prove a finding (with confidence >= 70). */
export const PROOF_TYPES = [
  'exploit_success', 'access_gained', 'privilege_escalation', 'credential_found', 'vulnerability_confirmed',
] as const
/** score_model.PROOF_MIN_AGENT_CONFIDENCE and AGENT_CONFIDENCE_DEFAULT. */
export const PROOF_MIN_CONFIDENCE = 70
export const PROOF_DEFAULT_CONFIDENCE = 80

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/

function checked(v: string): string {
  if (!IDENTIFIER.test(v)) throw new Error(`not a Cypher identifier: ${v}`)
  return v
}

/** A ChainFinding that proves what it touches (score_model.is_proven, fact_queries "proof"). */
export function proofChainFinding(cf: string): string {
  checked(cf)
  return `${cf}.finding_type IN [${PROOF_TYPES.map(t => `'${t}'`).join(', ')}] ` +
    `AND coalesce(toInteger(${cf}.confidence), ${PROOF_DEFAULT_CONFIDENCE}) >= ${PROOF_MIN_CONFIDENCE}`
}

/**
 * A Cypher predicate: the agent proved the finding bound to `v`. The subquery's
 * variable has a name no caller uses: a bound `cf` would be read as the outer one.
 */
export function agentProofCypher(v: string): string {
  checked(v)
  return (
    `((coalesce(${v}.source, '') = 'agent' AND coalesce(${v}.agent_proven, false) = true) ` +
    `OR EXISTS { MATCH (agentProofCf:ChainFinding)-[:CONFIRMS]->(${v}) ` +
    `WHERE agentProofCf.user_id = ${v}.user_id AND agentProofCf.project_id = ${v}.project_id ` +
    `AND ${proofChainFinding('agentProofCf')} })`
  )
}

export interface AgentProofProps {
  source?: unknown
  agent_proven?: unknown
  /** Computed by the reader, never stored: see above. */
  agent_proof?: unknown
}

export function agentProved(p: AgentProofProps): boolean {
  return p.agent_proof === true || (p.source === 'agent' && p.agent_proven === true)
}

interface GraphEnd { id?: string }
interface ProofGraph {
  nodes?: { id: string; type: string; properties?: Record<string, unknown> }[]
  links?: { source: string | GraphEnd; target: string | GraphEnd; type: string }[]
}

/** `proofChainFinding` on a graph node's properties; a confidence that is no number is the writer's default. */
function provesWhatItTouches(p: Record<string, unknown> | undefined): boolean {
  if (!(PROOF_TYPES as readonly unknown[]).includes(p?.finding_type)) return false
  const raw = p?.confidence
  const n = raw === null || raw === undefined || raw === '' ? NaN : Math.trunc(Number(raw))
  return (Number.isFinite(n) ? n : PROOF_DEFAULT_CONFIDENCE) >= PROOF_MIN_CONFIDENCE
}

/** Whether a proof-grade ChainFinding CONFIRMS this node in the loaded graph payload. */
export function agentProofInGraph(nodeId: string, graph: ProofGraph | null | undefined): boolean {
  const end = (e: string | GraphEnd) => (typeof e === 'object' && e ? e.id : e)
  const sources = new Set((graph?.links ?? [])
    .filter(l => l.type === 'CONFIRMS' && end(l.target) === nodeId).map(l => end(l.source)))
  return sources.size > 0 &&
    (graph?.nodes ?? []).some(n => sources.has(n.id) && n.type === 'ChainFinding' && provesWhatItTouches(n.properties))
}
