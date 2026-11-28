/**
 * Code locations on the RedAmon agent's white-box findings: where in the source a person attached
 * to the project the agent placed a flaw. The agent checked each against the session's snapshot
 * (agentic/code_intel/locations.py) and stores it as one string, `path:line` or `path:start-end`,
 * optionally followed by ` (role symbol)`; this module reads that shape back. A string it cannot
 * read is shown as it is, never dropped and never trusted as more than text.
 *
 * File names come from the target's own code: callers render every part as text.
 */

export const CODE_ROLES = ['root_cause', 'sink', 'source', 'missing_check', 'related'] as const

/**
 * The properties that carry them: on the agent's Vulnerability and on a ChainFinding. A node
 * context handed to a chat leaves them out, since the chat may be a black-box session, which
 * must learn nothing of the target's code (agentic/CLAUDE.md).
 */
export const CODE_LOCATION_PROPS: ReadonlySet<string> = new Set([
  'agent_code_locations', 'agent_evidence_basis', 'code_locations', 'evidence_basis',
])

export interface CodeLocation {
  /** The stored string, as the agent wrote it. */
  raw: string
  path: string
  start: number | null
  end: number | null
  role: string | null
  symbol: string | null
}

const STORED = /^([^\n]{1,512}?):(\d{1,7})(?:-(\d{1,7}))?(?: \(([a-z_]{1,20})(?: ([^\s()]{1,80}))?\))?$/

export function parseCodeLocation(raw: string): CodeLocation {
  const m = STORED.exec(raw)
  if (!m) return { raw, path: raw, start: null, end: null, role: null, symbol: null }
  const start = Number(m[2])
  const end = m[3] ? Number(m[3]) : null
  return { raw, path: m[1], start, end: end && end > start ? end : null, role: m[4] ?? null, symbol: m[5] ?? null }
}

/** `app/db.py:21-24`: the place alone, for a monospace cell. */
export function codePlace(loc: CodeLocation): string {
  if (loc.start === null) return loc.raw
  return `${loc.path}:${loc.start}${loc.end ? `-${loc.end}` : ''}`
}

/** "missing check": a role in words. */
export function codeRoleText(role: string | null): string {
  return role ? role.replace(/_/g, ' ') : ''
}

/** Strings only, each once, in their stored order. */
export function codeLocationList(v: unknown): string[] {
  if (!Array.isArray(v)) return []
  const out: string[] = []
  for (const x of v) if (typeof x === 'string' && x.trim() !== '' && !out.includes(x)) out.push(x)
  return out
}

export type EvidenceBasis = 'live' | 'both' | 'code'

export function readEvidenceBasis(v: unknown): EvidenceBasis | null {
  return v === 'live' || v === 'both' || v === 'code' ? v : null
}

/** The basis in words, or '' for a finding no white-box session saw. */
export function evidenceBasisText(basis: EvidenceBasis | null): string {
  switch (basis) {
    case 'both': return 'Tested live, and the attached source code shows where'
    case 'live': return 'Tested live; the source code did not place it'
    case 'code': return 'Found in the attached source code only: never tested live'
    default: return ''
  }
}

/** One line for a report or a tool answer: `app/db.py:21 (sink search); ...`. */
export function codeLocationsLine(locations: string[], max = 10): string {
  const shown = locations.slice(0, max)
  const more = locations.length - shown.length
  return shown.join('; ') + (more > 0 ? `; and ${more} more` : '')
}
