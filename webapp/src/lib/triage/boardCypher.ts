/**
 * The Priority Board's grouping fragments, for Cypher the webapp writes itself
 * (Insights' board status and Findings charts). Ports of the triage mixin's
 * `_PERSON_DECIDED`, `_DECIDED_BY` and the section CASE of `_board_row` /
 * `triage_facets` (graph_db/mixins/recon/triage_mixin.py); boardCypher.test.ts
 * reads the Python and pins each string equal, so the two cannot drift.
 *
 * Insights groups the COUNTED set with these (plan §5.1), never the agent's
 * `triage_facets` op: that filters `NOT n:Muted` only, so its sections would
 * include agent leads and stale findings and not sum to the cards.
 */

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/

function checked(v: string): string {
  if (!IDENTIFIER.test(v)) throw new Error(`not a Cypher identifier: ${v}`)
  return v
}

/** The board's sections, in their fixed order. */
export const SECTION_RANKED = 0
export const SECTION_NOT_TRIAGED = 1
export const SECTION_FALSE_POSITIVE = 2
export const SECTION_RESOLVED = 3

/** A person's Real / False positive / Same as stands; a Reset (`unreviewed`) is no decision. */
export function personDecidedCypher(v: string): string {
  checked(v)
  return `(coalesce(${v}.triage_source, '') = 'human' ` +
    `AND coalesce(${v}.triage_status, '') IN ['confirmed', 'likely_noise', 'duplicate'])`
}

/**
 * Which layer set the final values, derived the way a tolerant reader must for
 * a node no v3.2 publish touched. A row no run scored and no person decided
 * reads `rules` here: callers that count "who set the final rank" count only
 * scored or person-decided rows.
 */
export function decidedByCypher(v: string): string {
  checked(v)
  return `coalesce(${v}.triage_decided_by, CASE WHEN ${personDecidedCypher(v)} THEN 'person' ` +
    `WHEN coalesce(${v}.triage_source, '') = 'ai' THEN 'review' ELSE 'rules' END)`
}

/**
 * The board section of the finding bound to `v` (0 ranked, 1 not triaged, 2
 * likely FP, 3 resolved). A person's "Same as" is in Resolved: the finding it
 * names keeps its own rank and is the one counted.
 */
export function sectionCypher(v: string): string {
  checked(v)
  return 'CASE ' +
    `WHEN coalesce(${v}.triage_state, 'open') IN ['fixed', 'gone', 'inactive', 'duplicate'] ` +
    `OR coalesce(${v}.triage_status, 'unreviewed') = 'duplicate' THEN ${SECTION_RESOLVED} ` +
    `WHEN coalesce(${v}.triage_state, 'open') = 'false_positive' ` +
    `OR coalesce(${v}.triage_status, 'unreviewed') = 'likely_noise' THEN ${SECTION_FALSE_POSITIVE} ` +
    `WHEN coalesce(${v}.triage_run_id, '') = '' THEN ${SECTION_NOT_TRIAGED} ` +
    `ELSE ${SECTION_RANKED} END`
}

/**
 * The board row's host (`_board_row`): the model's host; else, for the RedAmon
 * agent's own finding, the host it was tested on (its parent may be a url-less
 * Endpoint, a Port or the org Domain); else the finding's parent asset.
 */
export const BOARD_PARENT_RELS = 'HAS_VULNERABILITY|FOUND_AT|HAS_SECRET|HAS_FINDING'

export function boardHostCypher(v: string, parent: string): string {
  checked(v)
  checked(parent)
  return `coalesce(${v}.triage_host, CASE WHEN ${v}.source = 'agent' THEN ${v}.host END, ` +
    `${parent}.name, ${parent}.address, ${parent}.url, '')`
}
