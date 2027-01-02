/** @vitest-environment node */
/**
 * The board's rows as Insights reads them: the worklist drops stale rows and,
 * unless asked, agent leads; an older agent's rows (no `agent_lead`) are never
 * taken for leads; act-now, high-signal targets and fix groups follow the
 * board's own dispositions, tiers and sections; filters narrow exactly.
 */
import { describe, test, expect } from 'vitest'
import type { TriageFinding } from '@/lib/triage/layers'
import {
  actNow, dispositionLine, filterRows, fixGroups, highSignalTargets, knowsLeads, reportableRows, toWorkRow, withRowsPastCap,
  worklistRows,
} from './rows'

const base = { severity: 'high', source: 'nuclei', triage_status: 'unreviewed', triage_confidence: null, triage_reason: null } as const
const f = (id: string, over: Partial<TriageFinding> = {}): TriageFinding => ({
  id, label: 'Vulnerability', name: id, ...base, section: 0, triage_run_id: 'run-1', triage_state: 'open', ...over,
} as TriageFinding)

const ROWS = [
  f('rep', { triage_tier: 'T1', triage_tier_rule: 'proven', triage_priority_score: 95, triage_disposition: 'reportable', host: 'a.example.test', triage_group_key: 'g1', triage_fix_lever: 'Patch it' }),
  f('t2', { triage_tier: 'T2', triage_priority_score: 60, triage_disposition: 'candidate', triage_blocker: 'reachable now unknown', host: 'a.example.test', triage_group_key: 'g1' }),
  f('t3', { triage_tier: 'T3', triage_priority_score: 30, triage_disposition: 'candidate', triage_blocker: 'credible', host: 'b.example.test', triage_group_key: 'g2' }),
  f('aifp', { section: 2, triage_state: 'false_positive', triage_tier: 'T4', triage_priority_score: 0, triage_disposition: 'candidate', triage_blocker: 'AI review: likely false positive', triage_group_key: 'g1', host: 'a.example.test' }),
  f('fixed', { section: 3, triage_state: 'fixed', triage_tier: 'T4', triage_tier_rule: 'the scanner confirmed it is patched', triage_priority_score: 0, triage_group_key: 'g1' }),
  f('new', { section: 1, triage_run_id: '' }),
  f('lead', { section: 1, triage_run_id: '', agent_lead: true, source: 'route_exposure' }),
  f('gone', { stale_since: '2026-11-20T00:00:00Z', triage_tier: 'T1', triage_disposition: 'reportable', triage_tier_rule: 'proven', triage_priority_score: 90 }),
].map(toWorkRow)

describe('the worklist', () => {
  test('never a stale row; a lead only on request', () => {
    expect(worklistRows(ROWS, false).map(r => r.f.id)).toEqual(['rep', 't2', 't3', 'aifp', 'fixed', 'new'])
    expect(worklistRows(ROWS, true).map(r => r.f.id)).toContain('lead')
    expect(worklistRows(ROWS, true).map(r => r.f.id)).not.toContain('gone')
  })

  test('an agent older than agent_lead sends no field: no row is taken for a lead and the toggle stays hidden', () => {
    const old = [f('x'), f('y', { source: 'route_exposure' })]
    expect(knowsLeads(old)).toBe(false)
    expect(old.map(toWorkRow).every(r => !r.lead)).toBe(true)
    expect(knowsLeads([f('z', { agent_lead: false })])).toBe(true)
  })

  test('a never-scored row decided nothing; a person-decided one did', () => {
    expect(toWorkRow(f('n', { section: 1, triage_run_id: '', triage_decided_by: 'rules' })).decided).toBeNull()
    expect(toWorkRow(f('p', { section: 1, triage_run_id: '', triage_decided_by: 'person', triage_status: 'confirmed', triage_source: 'human' })).decided).toBe('person')
  })
})

describe('the Overview lists', () => {
  test('act now: reportable first, then T1/T2 candidates, never stale, lead or excluded', () => {
    expect(actNow(ROWS).map(r => r.f.id)).toEqual(['rep', 't2'])
  })

  test('high-signal targets group by the exact board host', () => {
    expect(highSignalTargets(ROWS)).toEqual([expect.objectContaining({ host: 'a.example.test', reportable: 1, T1: 1, T2: 1 })])
  })

  test("a person's Real on a finding no run scored is reportable in every Overview list", () => {
    const real = f('agent-real', { section: 1, triage_run_id: '', source: 'agent', host: 'c.example.test',
      triage_status: 'confirmed', triage_source: 'human', triage_decided_by: 'person' })
    const rows = [...ROWS, toWorkRow(real)]
    expect(reportableRows(rows).map(r => r.f.id)).toEqual(['rep', 'agent-real'])
    expect(actNow(rows).map(r => r.f.id)).toEqual(['rep', 'agent-real', 't2'])
    expect(highSignalTargets(rows)).toEqual([
      expect.objectContaining({ host: 'a.example.test', reportable: 1, T1: 1, T2: 1 }),
      expect.objectContaining({ host: 'c.example.test', reportable: 1, T1: 0, T2: 0, labels: ['Vulnerability'] }),
    ])
  })

  test('high-signal targets: a never-scored candidate, lead or stale row names no host', () => {
    const rows = [
      f('cand', { section: 1, triage_run_id: '', host: 'd.example.test' }),
      f('lead', { section: 1, triage_run_id: '', host: 'd.example.test', agent_lead: true,
        triage_status: 'confirmed', triage_source: 'human' }),
      f('gone', { section: 1, triage_run_id: '', host: 'd.example.test', stale_since: '2026-11-20T00:00:00Z',
        triage_status: 'confirmed', triage_source: 'human' }),
    ].map(toWorkRow)
    expect(highSignalTargets(rows)).toEqual([])
  })

  test('act now keeps its length; reportableRows still counts every reportable row past it', () => {
    const many = Array.from({ length: 9 }, (_, i) => toWorkRow(f(`r${i}`, { section: 1, triage_run_id: '',
      triage_status: 'confirmed', triage_source: 'human', triage_decided_by: 'person' })))
    expect(actNow(many)).toHaveLength(7)
    expect(reportableRows(many)).toHaveLength(9)
  })

  test('fix groups: scored, open, counted rows only; the fix text and the best row', () => {
    const groups = fixGroups(ROWS)
    const g1 = groups.find(g => g.key === 'g1')!
    expect(g1.rows.map(r => r.f.id)).toEqual(['rep', 't2'])
    expect(g1).toMatchObject({ fix: 'Patch it', reportable: 1 })
    expect(g1.best.f.id).toBe('rep')
  })
})

describe('the line under a disposition', () => {
  test('proof names its source when known; a candidate its blocker; a closed row its stored rule', () => {
    expect(dispositionLine(ROWS[0], 'GVM active check')).toBe('Proven by a GVM active check')
    expect(dispositionLine(ROWS[0])).toMatch(/Proven/)
    expect(dispositionLine(ROWS[1])).toBe('reachable now unknown')
    expect(dispositionLine(ROWS[4])).toBe('the scanner confirmed it is patched')
    expect(dispositionLine(ROWS[3])).toBe('AI review: likely false positive')
  })

  test("a person's Same as names its target, scored or not, and is never called a false positive", () => {
    const sameAs = { source: 'agent', section: 3, triage_state: 'duplicate', triage_status: 'duplicate' as const,
                     triage_source: 'human', triage_decided_by: 'person', triage_duplicate_of: 'nuclei-sqli-1',
                     triage_duplicate_of_label: 'Vulnerability' }
    const scored = toWorkRow(f('agent-a', { ...sameAs, triage_tier_rule: 'marked by you as the same finding as another' }))
    const noBase = toWorkRow(f('agent-b', { ...sameAs, triage_run_id: '', triage_tier_rule: '' }))
    for (const row of [scored, noBase]) {
      expect(row.disposition).toBe('excluded')
      expect(dispositionLine(row)).toBe('Same as nuclei-sqli-1')
    }
    const labelOnly = toWorkRow(f('agent-c', { ...sameAs, triage_duplicate_of: null, triage_tier_rule: '' }))
    expect(dispositionLine(labelOnly)).toBe('Same as Vulnerability')
    const fp = toWorkRow(f('fp', { section: 2, triage_state: 'false_positive', triage_status: 'likely_noise',
                                   triage_source: 'human', triage_tier_rule: '' }))
    expect(dispositionLine(fp)).toBe('marked a false positive by a person')
  })
})

describe("the agent's proof on a finding no run has scored", () => {
  const untriaged = { section: 1, triage_run_id: '', triage_tier_rule: '', triage_tier: '' }
  const own = toWorkRow(f('own', { ...untriaged, source: 'agent', agent_proof: true }))
  const lead = toWorkRow(f('lead', { ...untriaged, source: 'injection_point_scan', agent_proof: true }))
  const waiting = toWorkRow(f('waiting', { ...untriaged, source: 'injection_point_scan', agent_proof: false }))

  test('is reportable with no tier or score, and says who proved it', () => {
    for (const r of [own, lead]) {
      expect([r.disposition, r.blocker, r.tier, r.score]).toEqual(['reportable', null, null, null])
      expect(dispositionLine(r)).toBe('Proven by the RedAmon agent')
    }
    expect(dispositionLine(own, 'RedAmon agent')).toBe('Demonstrated by the RedAmon agent')
    expect(waiting.disposition).toBe('candidate')
  })

  test('is listed first and makes its host a target', () => {
    expect(reportableRows([waiting, own, lead]).map(r => r.f.id)).toEqual(['own', 'lead'])
    expect(actNow([waiting, own, lead]).map(r => r.f.id)).toEqual(['own', 'lead'])
  })
})

describe('the board read past its cap', () => {
  test("appends each person-decided row the first read missed, after the first read's rows", () => {
    const first = [f('a'), f('b', { label: 'Secret' })]
    const person = [f('b', { label: 'Secret', name: 'second copy' }), f('b'), f('z', { section: 1, triage_run_id: '' })]
    const merged = withRowsPastCap(first, person)
    expect(merged.map(x => `${x.label}:${x.id}`)).toEqual(['Vulnerability:a', 'Secret:b', 'Vulnerability:b', 'Vulnerability:z'])
    // A row in both reads is the first read's own copy.
    expect(merged[1].name).toBe('b')
  })

  test('several reads: a row in two of them is added once', () => {
    const merged = withRowsPastCap([f('a')], [f('real'), f('both')], [f('both'), f('proven')])
    expect(merged.map(x => x.id)).toEqual(['a', 'real', 'both', 'proven'])
  })

  test('nothing to add leaves the first read as it was', () => {
    const first = [f('a')]
    expect(withRowsPastCap(first, [])).toEqual(first)
    expect(withRowsPastCap(first, [f('a')])).toEqual(first)
  })
})

describe('filters', () => {
  const s = { disp: null, tier: null, label: null, source: null, decided: null, host: null, blocker: null, q: null }
  test('each filter narrows exactly', () => {
    expect(filterRows(ROWS, { ...s, tier: 'T2' }).map(r => r.f.id)).toEqual(['t2'])
    expect(filterRows(ROWS, { ...s, disp: 'candidate', blocker: 'credible' }).map(r => r.f.id)).toEqual(['t3'])
    expect(filterRows(ROWS, { ...s, host: 'b.example.test' }).map(r => r.f.id)).toEqual(['t3'])
    expect(filterRows(ROWS, { ...s, q: 'AIFP' }).map(r => r.f.id)).toEqual(['aifp'])
  })
})
