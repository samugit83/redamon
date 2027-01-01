/**
 * The Priority Board's rows as Insights reads them (plan §5.2). Pure.
 *
 * The board lists every unmuted finding; Insights counts the counted set
 * (plan §3), so a row a later scan stopped reporting (`stale_since`) leaves the
 * worklist, and an unconfirmed agent lead (`agent_lead`) leaves it unless the
 * person asks for leads. An agent older than `agent_lead` sends no field: the
 * row is then not known to be a lead, and the toggle stays hidden.
 *
 * Every disposition, tier and section is the board's own (`readDisposition`,
 * `tierOf`, the server's `section`): nothing here ranks anything.
 */
import { agentProved } from '@/lib/triage/agentProof'
import { readDisposition, BLOCKER_NOT_TRIAGED, type Disposition } from '@/lib/triage/disposition'
import {
  duplicateTargetText, personDecided, personDuplicate, tierOf, type TriageFinding, type TriageTier,
} from '@/lib/triage/layers'
import { AGENT_PROOF_KIND, foundByOf, type DecidedBy } from '@/lib/insights/vocab'
import type { InsightsState } from '../../insightsUrl'

export interface WorkRow {
  f: TriageFinding
  key: string
  disposition: Disposition
  blocker: string | null
  section: number
  tier: TriageTier | null
  score: number | null
  lead: boolean
  stale: boolean
  /** Who set the final values; null on a row no run scored and no person decided. */
  decided: DecidedBy | null
}

export function rowKey(f: Pick<TriageFinding, 'id' | 'label'>): string {
  return `${f.label}:${f.id}`
}

export function toWorkRow(f: TriageFinding): WorkRow {
  const d = readDisposition(f) ?? { disposition: 'candidate' as Disposition, blocker: BLOCKER_NOT_TRIAGED }
  const section = typeof f.section === 'number' ? f.section : 1
  const scored = Boolean(f.triage_run_id)
  const decidedRaw = f.triage_decided_by
  const decided = (scored || personDecided(f)) && (decidedRaw === 'rules' || decidedRaw === 'review' || decidedRaw === 'person')
    ? decidedRaw : null
  return {
    f, key: rowKey(f), disposition: d.disposition, blocker: d.blocker, section,
    tier: section === 0 ? tierOf(f) : null,
    score: section === 0 && typeof f.triage_priority_score === 'number' ? f.triage_priority_score : null,
    lead: f.agent_lead === true,
    stale: Boolean(f.stale_since),
    decided,
  }
}

/** Whether the board's agent says which rows are leads (an older agent sends no field). */
export function knowsLeads(findings: TriageFinding[]): boolean {
  return findings.some(f => typeof f.agent_lead === 'boolean')
}

/**
 * The board read past its row cap: the first rows in board order, then each row of the other
 * reads (person-decided, proven by the agent) that is not already among them. The board returns
 * its top rows only, and a finding made reportable before any run scored it sits in "Not triaged
 * yet", after every ranked row, so on a large project it never came back: the Reportable card
 * counted it and no list could show it. Every other reportable row is proven by a run, so it is
 * T1 and ranked first. Each read has the board's order, so what it appends follows it.
 */
export function withRowsPastCap(first: TriageFinding[], ...more: TriageFinding[][]): TriageFinding[] {
  const seen = new Set(first.map(rowKey))
  const out = [...first]
  for (const f of more.flat()) {
    if (seen.has(rowKey(f))) continue
    seen.add(rowKey(f))
    out.push(f)
  }
  return out
}

/** The rows the worklist shows: never a stale one; a lead only on request. */
export function worklistRows(rows: WorkRow[], showLeads: boolean): WorkRow[] {
  return rows.filter(r => !r.stale && (showLeads || !r.lead))
}

const OPEN_TIERS: TriageTier[] = ['T1', 'T2']

function countedOpen(rows: WorkRow[]): WorkRow[] {
  return rows.filter(r => !r.stale && !r.lead && r.disposition !== 'excluded' && r.section !== 2)
}

/** The counted reportable rows, in board order: what the Findings tab lists under Reportable. */
export function reportableRows(rows: WorkRow[]): WorkRow[] {
  return countedOpen(rows).filter(r => r.disposition === 'reportable')
}

/** Reportable first, then Act now / Act soon candidates, in board order. */
export function actNow(rows: WorkRow[], n = 7): WorkRow[] {
  const hot = countedOpen(rows).filter(r => r.disposition === 'candidate' && r.section === 0 && r.tier && OPEN_TIERS.includes(r.tier))
  return [...reportableRows(rows), ...hot].slice(0, n)
}

export interface Target { host: string; reportable: number; T1: number; T2: number; labels: string[]; top: WorkRow }

/**
 * Hosts carrying reportable or Act now / Act soon findings, by the board row's exact host. A
 * reportable row counts in any section: a person's Real, or the agent's proof, on a finding no run
 * has scored yet is reportable in "Not triaged yet". Only a ranked row has a tier.
 */
export function highSignalTargets(rows: WorkRow[], n = 6): Target[] {
  const by = new Map<string, Target & { labelSet: Set<string> }>()
  for (const r of countedOpen(rows)) {
    if (!r.f.host) continue
    if (!(r.disposition === 'reportable' ||
      (r.section === 0 && r.disposition === 'candidate' && r.tier && OPEN_TIERS.includes(r.tier)))) continue
    const e = by.get(r.f.host) ?? { host: r.f.host, reportable: 0, T1: 0, T2: 0, labels: [], labelSet: new Set<string>(), top: r }
    if (r.disposition === 'reportable') e.reportable++
    if (r.tier === 'T1') e.T1++
    if (r.tier === 'T2') e.T2++
    e.labelSet.add(r.f.label)
    by.set(r.f.host, e)
  }
  return [...by.values()].map(({ labelSet, ...e }) => ({ ...e, labels: [...labelSet] }))
    .sort((a, b) => b.reportable - a.reportable || b.T1 - a.T1 || b.T2 - a.T2 || a.host.localeCompare(b.host))
    .slice(0, n)
}

export interface FixGroup { key: string; fix: string | null; rows: WorkRow[]; hosts: string[]; best: WorkRow; reportable: number }

/** One problem, one fix (`triage_group_key`): scored, open, counted rows only. */
export function fixGroups(rows: WorkRow[]): FixGroup[] {
  const by = new Map<string, FixGroup & { hostSet: Set<string> }>()
  for (const r of rows) {
    if (r.stale || r.lead || !r.f.triage_run_id || !r.f.triage_group_key) continue
    if (r.disposition === 'excluded' || r.section === 2) continue
    const g = by.get(r.f.triage_group_key) ?? {
      key: r.f.triage_group_key, fix: null, rows: [], hosts: [], hostSet: new Set<string>(), best: r, reportable: 0,
    }
    g.rows.push(r)
    if (r.f.host) g.hostSet.add(r.f.host)
    if (!g.fix && r.f.triage_fix_lever) g.fix = r.f.triage_fix_lever
    if ((r.f.triage_priority_score ?? -1) > (g.best.f.triage_priority_score ?? -1)) g.best = r
    if (r.disposition === 'reportable') g.reportable++
    by.set(g.key, g)
  }
  return [...by.values()].map(({ hostSet, ...g }) => ({ ...g, hosts: [...hostSet] }))
    .sort((a, b) => (b.best.f.triage_priority_score ?? -1) - (a.best.f.triage_priority_score ?? -1) || a.key.localeCompare(b.key))
}

const PROOF_LINE: Record<string, string> = {
  'GVM active check': 'Proven by a GVM active check',
  [AGENT_PROOF_KIND]: 'Demonstrated by the RedAmon agent',
  'Agent exploit': 'Proven by the agent (exploit)',
  'Agent confirmed': 'Proven by the agent (CONFIRMS)',
  'Provider validated': 'Proven: the provider accepted it',
  'Malicious verdict': 'Proven: listed as malware',
  'Proven CVE': 'Proven: its CVE was exploited',
}

/** The line under a disposition chip: why it sits in that column, in the board's words. */
export function dispositionLine(r: WorkRow, proofKind?: string | null): string {
  const f = r.f
  if (r.disposition === 'reportable') {
    if (f.triage_tier_rule === 'proven') return (proofKind && PROOF_LINE[proofKind]) || 'Proven (stored rule “proven”)'
    if (agentProved(f)) return (proofKind && PROOF_LINE[proofKind]) || 'Proven by the RedAmon agent'
    return `Confirmed by a person${f.decided_via === 'mcp' ? ' (MCP)' : ''}`
  }
  if (r.disposition === 'candidate') return r.blocker ?? BLOCKER_NOT_TRIAGED
  if (r.disposition === 'info') return f.public_client_key ? 'public by design' : 'no impact, even if real'
  // Before the tier rule: a Same as on a finding no run scored has none.
  if (personDuplicate(f)) return `Same as ${duplicateTargetText(f)}`
  if (f.triage_tier_rule) return f.triage_tier_rule
  return personDecided(f) ? 'marked a false positive by a person' : `resolved (${f.triage_state ?? 'closed'})`
}

type Filters = Pick<InsightsState, 'disp' | 'tier' | 'label' | 'source' | 'decided' | 'host' | 'blocker' | 'q'>
  & Partial<Pick<InsightsState, 'found'>>

export function filterRows(rows: WorkRow[], s: Filters): WorkRow[] {
  const q = s.q?.toLowerCase() ?? null
  return rows.filter(r =>
    (!s.disp || r.disposition === s.disp) &&
    (!s.tier || (r.section === 0 && r.tier === s.tier)) &&
    (!s.label || r.f.label === s.label) &&
    (!s.source || r.f.source === s.source) &&
    (!s.found || foundByOf(r.f.source) === s.found) &&
    (!s.host || r.f.host === s.host) &&
    (!s.blocker || r.blocker === s.blocker) &&
    (!s.decided || r.decided === s.decided) &&
    (!q || `${r.f.name} ${r.f.location ?? ''} ${r.f.host ?? ''} ${r.f.node_id ?? ''} ${r.f.triage_detector ?? ''} ${r.f.id}`
      .toLowerCase().includes(q)))
}
