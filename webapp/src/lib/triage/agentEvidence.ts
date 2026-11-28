/**
 * The RedAmon agent's evidence for one of its own findings
 * (`Vulnerability {source: 'agent'}`), as the Priority Board panel, the Node
 * Inspector and the Insights drawer show it.
 *
 * Two readers, one shape: the board's detail payload carries an `agent` block
 * (graph_db triage_mixin `_AGENT_DETAIL`, sessions read through EVIDENCES and
 * capped there), and the Node Inspector builds the same block from the node's
 * own properties and the EVIDENCES links the graph payload already holds. Both
 * are tolerant: a field an older agent did not send reads as unknown, never as
 * a claim.
 *
 * Titles are agent- and target-influenced text: callers render them as text.
 */
import { codeLocationList, readEvidenceBasis, type EvidenceBasis } from '@/lib/codeLocations'

/** The parts of the graph payload's node and link shapes this module reads. */
interface GraphNodeLike { id: string; name?: string; type: string; properties?: Record<string, unknown> }
interface GraphLike {
  nodes: GraphNodeLike[]
  links: { source: string | { id: string }; target: string | { id: string }; type: string }[]
}

export const AGENT_SOURCE = 'agent'

export interface AgentSession {
  chainId: string
  chatTitle: string | null
  findingTitle: string | null
  seenAt: string | null
  sightings: number
}

export interface AgentEvidence {
  proven: boolean
  proofType: string | null
  provenAt: string | null
  /** Every sighting, including those in chats since deleted. */
  observations: number
  anchorState: string | null
  anchorLabel: string | null
  possibleDuplicates: string[]
  /** The live sessions, newest first; `sessionCount` is how many there are. */
  sessions: AgentSession[]
  sessionCount: number
  /** The finding's board state; `gone` once a triage run resolved a host that left recon. */
  triageState: string | null
  /** White-box only: verified places in the attached source (lib/codeLocations.ts); [] otherwise. */
  codeLocations: string[]
  /** White-box only: what the finding rests on; null for a finding no white-box session saw. */
  evidenceBasis: EvidenceBasis | null
}

const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() !== '' ? v : null)

function count(v: unknown): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (v && typeof v === 'object' && 'low' in v) return Number((v as { low: number }).low) || 0
  return 0
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : []
}

export function isAgentFinding(props: { source?: unknown } | null | undefined, label?: string): boolean {
  return (label === undefined || label === 'Vulnerability') && props?.source === AGENT_SOURCE
}

/** The board detail's `agent` block, or null when the detail carries none. `row` is the detail's board row. */
export function readAgentEvidence(raw: unknown, row?: { triage_state?: unknown } | null): AgentEvidence | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const a = raw as Record<string, unknown>
  const sessions = (Array.isArray(a.sessions) ? a.sessions : [])
    .filter((s): s is Record<string, unknown> => !!s && typeof s === 'object' && typeof (s as { chain_id?: unknown }).chain_id === 'string')
    .map(s => ({
      chainId: s.chain_id as string,
      chatTitle: text(s.chat_title),
      findingTitle: text(s.finding_title),
      seenAt: text(s.seen_at),
      sightings: count(s.sightings),
    }))
  return {
    proven: a.proven === true,
    proofType: text(a.proof_type),
    provenAt: text(a.proven_at),
    observations: count(a.observations),
    anchorState: text(a.anchor_state),
    anchorLabel: text(a.anchor_label),
    possibleDuplicates: strings(a.possible_duplicate_of),
    sessions,
    sessionCount: Math.max(count(a.session_count), sessions.length),
    triageState: text(row?.triage_state),
    codeLocations: codeLocationList(a.code_locations),
    evidenceBasis: readEvidenceBasis(a.evidence_basis),
  }
}

const linkEnd = (end: string | { id: string }): string => (typeof end === 'string' ? end : end.id)

/** How many sessions the Node Inspector lists, the board detail's own cap. */
export const AGENT_SESSION_CAP = 20

/**
 * The same block from a graph node: its stored facts, and the sessions whose
 * ChainFindings EVIDENCE it in the graph payload. A chat deleted since took
 * its ChainFindings with it, so it is simply not there.
 */
export function agentEvidenceFromGraph(node: GraphNodeLike, graph: GraphLike | null | undefined): AgentEvidence {
  const p = node.properties ?? {}
  const byId = new Map((graph?.nodes ?? []).map(n => [n.id, n]))
  const chatTitle = new Map<string, string>()
  for (const n of graph?.nodes ?? []) {
    const id = text(n.properties?.chain_id)
    const title = text(n.properties?.title)
    if (n.type === 'AttackChain' && id && title) chatTitle.set(id, title)
  }
  const perChain = new Map<string, AgentSession>()
  for (const l of graph?.links ?? []) {
    if (l.type !== 'EVIDENCES' || linkEnd(l.target) !== node.id) continue
    const cf = byId.get(linkEnd(l.source))
    const chainId = text(cf?.properties?.chain_id)
    if (!cf || !chainId) continue
    const seenAt = text(cf.properties?.created_at)
    const prev = perChain.get(chainId)
    if (!prev) {
      perChain.set(chainId, {
        chainId, chatTitle: chatTitle.get(chainId) ?? null,
        findingTitle: text(cf.properties?.title) ?? text(cf.name), seenAt, sightings: 1,
      })
      continue
    }
    prev.sightings += 1
    if (seenAt && (!prev.seenAt || seenAt > prev.seenAt)) {
      prev.seenAt = seenAt
      prev.findingTitle = text(cf.properties?.title) ?? text(cf.name)
    }
  }
  const sessions = [...perChain.values()]
    .sort((a, b) => (b.seenAt ?? '').localeCompare(a.seenAt ?? '') || a.chainId.localeCompare(b.chainId))
  return {
    proven: p.agent_proven === true,
    proofType: text(p.agent_proof_type),
    provenAt: text(p.agent_proven_at),
    observations: count(p.agent_observations),
    anchorState: text(p.agent_anchor_state),
    anchorLabel: text(p.agent_anchor_label),
    possibleDuplicates: strings(p.possible_duplicate_of),
    sessions: sessions.slice(0, AGENT_SESSION_CAP),
    sessionCount: sessions.length,
    triageState: text(p.triage_state),
    codeLocations: codeLocationList(p.agent_code_locations),
    evidenceBasis: readEvidenceBasis(p.agent_evidence_basis),
  }
}

/** "exploit success": a ChainFinding type in words. */
export function proofTypeText(type: string | null): string {
  return type ? type.replace(/_/g, ' ') : ''
}

/**
 * Where the finding hangs in the recon graph, in words (graph_db/agent_vulnerability.py
 * ANCHOR_STATES). A host that left recon is resolved only once a triage run
 * marks it gone (`triageState`); until then the board still counts it open.
 */
export function anchorText(state: string | null, label: string | null, triageState: string | null = null): string {
  const parent = label ?? 'a recon node'
  switch (state) {
    case 'exact': return `Attached to ${parent}`
    case 'coarse': return `Attached to ${parent}: recon no longer has the exact place the agent named`
    case 'host_gone': return `Its host is no longer in the recon graph: attached to the ${label ?? 'Domain'}, ${
      triageState === 'gone' ? 'and a triage run counted it as resolved' : 'and the next triage run counts it as resolved'}`
    case 'unanchored': return 'Not attached to any recon node'
    default: return label ? `Attached to ${label}` : 'Attachment not recorded'
  }
}
