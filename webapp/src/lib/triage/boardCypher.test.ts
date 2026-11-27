/** @vitest-environment node */
/**
 * The board fragments Insights groups by are the triage mixin's own, read from
 * graph_db/mixins/recon/triage_mixin.py, never a second rule: a drift would put
 * a finding in one section on the board and another on Insights.
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  boardHostCypher, decidedByCypher, personDecidedCypher, sectionCypher,
  SECTION_FALSE_POSITIVE, SECTION_NOT_TRIAGED, SECTION_RANKED, SECTION_RESOLVED,
} from './boardCypher'

const MIXIN = readFileSync(resolve(__dirname, '../../../../graph_db/mixins/recon/triage_mixin.py'), 'utf8')

/** A Python assignment of adjacent (f-)string literals, joined, `{NAME}` left in place. */
function pyString(name: string): string {
  const m = MIXIN.match(new RegExp(`^${name} = \\(([\\s\\S]*?)\\)\\n`, 'm'))
  if (!m) throw new Error(`${name} not found`)
  return [...m[1].matchAll(/f?"([^"]*)"/g)].map(x => x[1]).join('')
}

const squash = (s: string) => s.replace(/\s+/g, ' ').trim()

describe('the board fragments equal the triage mixin', () => {
  test('a person decided', () => {
    expect(personDecidedCypher('n')).toBe(pyString('_PERSON_DECIDED'))
  })

  test('decided by', () => {
    const py = pyString('_DECIDED_BY').replace('{_PERSON_DECIDED}', pyString('_PERSON_DECIDED'))
    expect(decidedByCypher('n')).toBe(py)
  })

  test('the section numbers and their order', () => {
    for (const [name, value] of [['SECTION_RANKED', SECTION_RANKED], ['SECTION_NOT_TRIAGED', SECTION_NOT_TRIAGED],
      ['SECTION_FALSE_POSITIVE', SECTION_FALSE_POSITIVE], ['SECTION_RESOLVED', SECTION_RESOLVED]] as const) {
      expect(MIXIN).toMatch(new RegExp(`^${name} = ${value}$`, 'm'))
    }
  })

  test('the section rule is the board row\'s CASE', () => {
    const row = squash(MIXIN.slice(MIXIN.indexOf('def _board_row'), MIXIN.indexOf('_DERIVED = (')))
    expect(row).toContain("coalesce(n.triage_state, 'open') AS state")
    expect(row).toContain("coalesce(n.triage_status, 'unreviewed') AS status")
    expect(row).toContain("WHEN state IN ['fixed', 'gone', 'inactive', 'duplicate'] OR status = 'duplicate' THEN {SECTION_RESOLVED}")
    expect(row).toContain("WHEN state = 'false_positive' OR status = 'likely_noise' THEN {SECTION_FALSE_POSITIVE}")
    expect(row).toContain("WHEN coalesce(n.triage_run_id, '') = '' THEN {SECTION_NOT_TRIAGED}")
    const ts = sectionCypher('n')
    expect(ts).toContain("coalesce(n.triage_state, 'open') IN ['fixed', 'gone', 'inactive', 'duplicate'] " +
      "OR coalesce(n.triage_status, 'unreviewed') = 'duplicate' THEN 3")
    expect(ts).toContain("coalesce(n.triage_state, 'open') = 'false_positive' OR coalesce(n.triage_status, 'unreviewed') = 'likely_noise' THEN 2")
    expect(ts).toContain("coalesce(n.triage_run_id, '') = '' THEN 1 ELSE 0 END")
  })

  test("the host is the board row's own expression", () => {
    expect(squash(MIXIN)).toContain('OPTIONAL MATCH (parent)-[:HAS_VULNERABILITY|FOUND_AT|HAS_SECRET|HAS_FINDING]-(n)')
    // The mixin names the agent's source through its constant; the agent
    // module defines it once.
    const agentModule = readFileSync(resolve(__dirname, '../../../../graph_db/agent_vulnerability.py'), 'utf8')
    expect(agentModule).toMatch(/^SOURCE = "agent"$/m)
    expect(MIXIN).toContain('from graph_db.agent_vulnerability import SOURCE as _AGENT_SOURCE')
    const row = squash(MIXIN).replaceAll('{_AGENT_SOURCE}', 'agent')
    expect(row).toContain(`${boardHostCypher('n', 'parent')} AS host`)
    expect(boardHostCypher('n', 'parent')).toBe(
      "coalesce(n.triage_host, CASE WHEN n.source = 'agent' THEN n.host END, parent.name, parent.address, parent.url, '')")
  })

  test('a non-identifier is refused', () => {
    expect(() => sectionCypher('n) DETACH DELETE (m')).toThrow()
  })
})
