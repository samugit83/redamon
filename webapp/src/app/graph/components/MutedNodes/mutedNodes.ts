/**
 * The pure half of Muted Nodes: the request it sends, and how a row reads.
 * Kept apart from the component so both are tested without rendering.
 */

import { formatNodeId } from '../RedZoneTables/nodeId'
import { sourceLabel } from '@/lib/insights/vocab'

/**
 * Who muted a finding, as the table, the filter and the export tell it apart.
 * `multi` is a person's Multi mute: confirmed by them, but chosen in bulk from
 * AI suggestions, so never presented as a one-by-one judgement.
 */
export const MUTED_VIA_VALUES = ['person', 'multi', 'mcp', 'rule'] as const
export type RowMutedVia = (typeof MUTED_VIA_VALUES)[number]

export type MutedVia = 'all' | RowMutedVia | 'deleted_rule'

/** What another view opens Muted Nodes on: one token or batch, or one kind of muter. */
export interface MutedNodesFocus {
  token?: string
  mutedVia?: MutedVia
}

/** A Multi mute batch id, as the agent issues it; also what `muted_token` holds for one. */
export const MULTI_BATCH_PATTERN = /^mm-[0-9a-f]{8}$/

export interface MutedRow {
  id: string
  /** Neo4j's internal id, for the Node ID column only. `id` stays the key the
   *  selection, unmute and exemptions use. */
  node_id?: string | null
  label: string
  name: string
  severity: string
  source: string
  host: string
  muted_at: string | null
  muted_by: string
  /** `mcp`: an external agent on a person's token; `multi`: a person's Multi
   *  mute. `muted_by` is a person's id for both, so this, not `muted_by`, is
   *  what says the mute was not a one-by-one call. */
  muted_via: RowMutedVia
  /** `mcp` or `multi`, empty otherwise. Absent from an older agent. */
  muted_channel?: string
  /** The prefix of the token that made an agent mute (never the token), or a
   *  Multi mute's batch id. */
  muted_token?: string
  muted_reason: string
  stale_since: string | null
  triage_status: string
  triage_reason: string | null
  rule_kind: string | null
  rule_id: string | null
  rule_name: string | null
  rule_deleted: boolean
}

export interface MutedFacets {
  total: number
  by_person: number
  /** Absent from an agent older than MCP muting. */
  by_mcp?: number
  labels: Record<string, number>
  rules: { muted_by: string; count: number; reason: string; rule_name: string | null; rule_deleted: boolean }[]
  /** Agent mutes per token prefix, most first. */
  tokens?: { token: string; count: number }[]
  /** Absent from an agent older than Multi mute. */
  by_multi?: number
  /** Multi mutes per batch, most first. */
  batches?: { batch: string; count: number }[]
}

export interface MutedFilters {
  label: string
  mutedVia: MutedVia
  rule: string
  /** One token's mutes, by prefix, or one Multi mute batch's. */
  token: string
  search: string
}

export const EMPTY_FILTERS: MutedFilters = { label: '', mutedVia: 'all', rule: '', token: '', search: '' }

/** The filters a focus opens on; a batch id alone implies the Multi mute filter. */
export function focusFilters(focus: MutedNodesFocus | null | undefined): MutedFilters {
  if (!focus) return EMPTY_FILTERS
  const token = focus.token ?? ''
  const mutedVia = focus.mutedVia ?? (MULTI_BATCH_PATTERN.test(token) ? 'multi' : 'all')
  return { ...EMPTY_FILTERS, mutedVia, token }
}

export const PAGE_SIZE = 50

/** The largest export one request returns; the route's own cap. */
export const EXPORT_MAX = 5000

export function hasFilters(f: MutedFilters): boolean {
  return !!(f.label || f.mutedVia !== 'all' || f.rule || f.token || f.search.trim())
}

export function mutedQuery(
  projectId: string, filters: MutedFilters,
  page: { offset: number; limit: number }, facets = false,
): string {
  const q = new URLSearchParams({
    projectId, offset: String(page.offset), limit: String(page.limit),
  })
  if (filters.label) q.set('label', filters.label)
  if (filters.mutedVia !== 'all') q.set('mutedVia', filters.mutedVia)
  if (filters.rule) q.set('rule', filters.rule)
  if (filters.token) q.set('token', filters.token)
  if (filters.search.trim()) q.set('search', filters.search.trim())
  if (facets) q.set('facets', '1')
  return `/api/triage/muted?${q.toString()}`
}

/** "Vuln · nuclei": the functional label, plus the source in words when it adds something. */
export function kindLabel(row: Pick<MutedRow, 'label' | 'source'>): string {
  const short = row.label === 'Vulnerability' ? 'Vuln' : row.label
  return row.source ? `${short} · ${sourceLabel(row.source)}` : short
}

/**
 * Who, or which rule, muted a row, as the table and the export say it.
 * A rule that no longer exists shows the reason it wrote at the time, which
 * is all that is left of it.
 *
 * An agent's mute is checked BEFORE "you": it carries your user id in
 * `muted_by`, and reading it as "you" would present an agent's call as yours.
 * A Multi mute is yours, but always says it was one, with its batch.
 */
export function mutedByText(row: MutedRow, me: string | null | undefined): string {
  if (row.muted_via === 'rule') {
    if (row.rule_deleted) return `Rule (deleted): ${row.muted_reason || row.muted_by}`
    return `Rule: ${row.rule_name ?? row.muted_by}`
  }
  if (row.muted_via === 'mcp') {
    return row.muted_token ? `Agent (MCP) · ${row.muted_token}` : 'Agent (MCP)'
  }
  const who = me && row.muted_by === me ? 'you' : row.muted_by || '-'
  if (row.muted_via === 'multi') {
    return row.muted_token ? `${who} · Multi mute ${row.muted_token}` : `${who} · Multi mute`
  }
  if (me && row.muted_by === me) return 'you'
  return row.muted_by || '-'
}

export function stateText(row: Pick<MutedRow, 'stale_since'>): string {
  return row.stale_since ? 'resolved: no longer reported' : ''
}

export const EXPORT_COLUMNS = [
  'node_id', 'id', 'kind', 'name', 'severity', 'host', 'muted_by', 'muted_via', 'rule', 'token',
  'muted_reason', 'muted_at', 'state',
] as const

/** The rows an export writes: what the table shows, one column per field. */
export function exportRows(rows: MutedRow[], me: string | null | undefined): Record<string, unknown>[] {
  return rows.map(row => ({
    node_id: formatNodeId(row.node_id) ?? '',
    id: row.id,
    kind: kindLabel(row),
    name: row.name,
    severity: row.severity,
    host: row.host,
    muted_by: mutedByText(row, me),
    muted_via: row.muted_via,
    rule: row.muted_via === 'rule' ? row.muted_by : '',
    token: row.muted_via === 'mcp' || row.muted_via === 'multi' ? row.muted_token ?? '' : '',
    muted_reason: row.muted_reason,
    muted_at: row.muted_at ?? '',
    state: stateText(row),
  }))
}
