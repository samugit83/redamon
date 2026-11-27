/**
 * The three precomputed graph views.
 *
 * These are hand-written Cypher on a surface whose justification is that it
 * does not lie, and they project SCALARS - which the outbound tenant
 * post-validation explicitly cannot check. So `scope_query` on the agent side
 * is their sole isolation boundary, and the things that can go wrong are
 * properties of the query TEXT rather than of the code around it:
 *
 *  - an inline tenant property or a `$pid`, neither of which the exec endpoint
 *    can bind, and which injection turns into a duplicated map key;
 *  - a bare re-reference to a global node, which loses its exemption, gets
 *    tenant props injected, and then matches NOTHING - silently emptying the
 *    KEV signal that two of these views sort by;
 *  - a missing `stale_since` filter, which `scope_query` never adds, so counts
 *    would include findings a later scan stopped reporting and disagree with
 *    graph_summary;
 *  - naming the `Muted` label, which `scope_query` refuses outright.
 *
 * None of those produce an error at runtime. The first is a generic failure,
 * and the rest return HTTP 200 with a quietly wrong answer, which is why they
 * are asserted here against the query text itself.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { readFileSync } from 'fs'
import { resolve } from 'path'

const h = vi.hoisted(() => ({
  findProject: vi.fn(),
  execCypher: vi.fn(),
}))

vi.mock('@/lib/prisma', () => ({
  default: { project: { findUnique: (...a: unknown[]) => h.findProject(...a) } },
}))
vi.mock('@/lib/mcp/graphClient', () => ({
  execCypher: (...a: unknown[]) => h.execCypher(...a),
}))

import { McpScopeError, McpAccessDenied, __resetRateLimiter } from '@/lib/mcpAuth'
import { McpToolError } from './errors'
import {
  BLAST_RADIUS_CYPHER,
  EXPLOIT_PATHS_CYPHER,
  attackSurfaceCypher,
  getAttackSurfaceOverview,
  getBlastRadius,
  listExploitPaths,
} from './analyticsTools'
import type { McpContext } from './tools'
import { DECLARED_ONLY } from '@/lib/declaredOnly'
import { isReportCountable, reportBucketCypher, reportCountable } from '@/lib/triage/reportable'

const ctx = (scopes: string[] = ['recon:read']): McpContext => ({
  token: {
    tokenId: 't1', userId: 'owner', tokenPrefix: 'rdmn_mcp_aaaaaaaa',
    name: 'agent', scopes: scopes as never,
  },
})

const ALL_QUERIES = () => ({
  attack_surface: attackSurfaceCypher(),
  exploit_paths: EXPLOIT_PATHS_CYPHER,
  blast_radius: BLAST_RADIUS_CYPHER,
})

beforeEach(() => {
  vi.clearAllMocks()
  __resetRateLimiter()
  h.findProject.mockResolvedValue({ id: 'p1', userId: 'owner' })
  h.execCypher.mockResolvedValue({ records: [{ subdomains: 3 }] })
})

describe('the Cypher is compatible with the endpoint that runs it', () => {
  test('no query binds a parameter, because the exec endpoint binds only the tenant', () => {
    // GraphExecRequest has no params field at all: the cypher branch binds
    // exactly tenant_user_id and tenant_project_id. A carried-over `$pid` dies
    // on ParameterMissing and surfaces as a generic "graph query failed".
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      const params = q.match(/\$[A-Za-z_][A-Za-z0-9_]*/g) ?? []
      expect(params, `${name} binds a parameter`).toEqual([])
    }
  })

  test('no query carries an inline tenant property', () => {
    // Injection would turn `{project_id: $pid}` into a DUPLICATED key in one
    // map literal. Scoping is the injector's job, not the query's.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      expect(q, `${name}`).not.toMatch(/project_id\s*:/)
      expect(q, `${name}`).not.toMatch(/user_id\s*:/)
    }
  })

  test('no query names the Muted label, which scope_query refuses outright', () => {
    // This is also why notMuted() from @/lib/graphMute cannot be used here: its
    // text contains 'Muted', so it would turn every one of these into a hard
    // refusal. The exclusion still happens, server-side, after this text.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      expect(q, `${name}`).not.toMatch(/Muted/)
    }
  })

  test('every query has at least one labelled node pattern', () => {
    // A query with none is hard-rejected: it cannot be proven scoped.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      expect(q, `${name}`).toMatch(/\([a-z0-9]+:[A-Z]/)
    }
  })

  test('no query returns a whole node or a property bag', () => {
    // The graph stores raw secrets: Secret.matched_text is the full match, and
    // redaction happens in React at render time, not in the store.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      expect(q, `${name}`).not.toMatch(/properties\s*\(/)
      expect(q, `${name}`).not.toMatch(/matched_text/)
      // No node VARIABLE is returned, only aliased scalars. Returning `c` or
      // `t` would ship the node's whole property bag.
      const returned = (q.match(/^RETURN ([\s\S]*?)(?:\nORDER BY|\nLIMIT|$)/m) ?? [])[1] ?? ''
      for (const v of ['t', 'c', 'm', 'cap', 'ex', 'bu', 'svc', 'p']) {
        expect(returned, `${name} returns the node ${v}`).not.toMatch(new RegExp(`(^|[\\s,])${v}([\\s,]|$)`))
      }
    }
  })

  test('every query is bounded', () => {
    // The exec path caps at 1000 rows against the UI routes' 200,000, so a
    // group-by with no LIMIT truncates or 413s on a large project.
    expect(EXPLOIT_PATHS_CYPHER).toMatch(/LIMIT \d+/)
    expect(BLAST_RADIUS_CYPHER).toMatch(/LIMIT \d+/)
    // The overview is a chained aggregation: it yields exactly one row by
    // construction, so a LIMIT would be noise.
    expect(attackSurfaceCypher()).toMatch(/^RETURN /m)
  })
})

// REGRESSION (plan A.9, measured against the live views): a bare re-reference
// to a CVE or MitreData node loses its global-reference exemption, gets tenant
// props injected, and matches nothing - because those nodes carry no tenant
// props by design. The UI's kill-chain view reports cisaKev false for every row
// and the blast-radius view sorts by a kevCount that is permanently 0. HTTP
// 200, no error, view renders, ranking silently gone.
describe('REGRESSION: global-reference labels are spelled out on every re-reference', () => {
  test('no GLOBAL-reference node is ever re-referenced bare', () => {
    // Only the global labels matter here. A bare `(t)` is fine and in fact
    // correct: Technology IS tenant-scoped, so injection adding tenant props to
    // it is the intended behaviour. CVE, MitreData and Capec carry no tenant
    // props at all, so the same injection empties the match.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      const bare = q.match(/\((c|m|cap)\)/g) ?? []
      expect(bare, `${name} re-references a global node without its label`).toEqual([])
    }
  })

  test('the KEV join names CVE on BOTH sides', () => {
    // This exact pattern is the one that empties the KEV signal.
    expect(EXPLOIT_PATHS_CYPHER).toContain('(ex:ExploitGvm)-[:EXPLOITED_CVE]->(c:CVE)')
    expect(BLAST_RADIUS_CYPHER).toContain('(ex:ExploitGvm)-[:EXPLOITED_CVE]->(c:CVE)')
  })

  test('the CWE join names both global labels', () => {
    expect(EXPLOIT_PATHS_CYPHER).toContain('(c:CVE)-[:HAS_CWE]->(m:MitreData)')
  })
})

describe('the stale half is written by hand', () => {
  test('every muteable label in these queries carries a stale_since filter', () => {
    // scope_query injects `!Muted` but NEVER `stale_since IS NULL`, so without
    // this these tools would count findings a later scan stopped reporting and
    // disagree with graph_summary.
    expect(EXPLOIT_PATHS_CYPHER).toMatch(/ex\.stale_since IS NULL/)
    expect(BLAST_RADIUS_CYPHER).toMatch(/ex\.stale_since IS NULL/)
    const overview = attackSurfaceCypher()
    for (const v of ['b0', 'b1', 'b2', 'b3', 'b4', 'b5', 'b6', 'b7']) {
      expect(overview, `${v} has no stale filter`).toMatch(new RegExp(`${v}\\.stale_since IS NULL`))
    }
  })

  // REGRESSION: PLACEMENT, not presence. `WITH ... WHERE ex.stale_since IS NULL`
  // DROPS the row, and the row carries the CVE - so a CVE whose only exploit
  // record is stale disappears from the ranking, taking its CVSS out of
  // maxCvss and its technology possibly out of the result entirely. Attached to
  // the OPTIONAL MATCH instead, a stale exploit simply does not match, `ex` is
  // null, and the CVE is still counted with knownExploitCount 0.
  //
  // The original test asserted the predicate was PRESENT, which it was, and
  // passed while the query was wrong.
  test('REGRESSION: every stale filter sits on its OPTIONAL MATCH, not on a WITH', () => {
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      for (const line of q.split('\n')) {
        if (!/stale_since/.test(line)) continue
        expect(line.trimStart(), `${name}: "${line.trim()}" filters rows instead of the match`)
          .toMatch(/^OPTIONAL MATCH /)
      }
    }
  })

  test('REGRESSION: no query drops rows on a null-or-fresh test', () => {
    // The specific shape of the bug, pinned so it cannot come back in another
    // form: `ex IS NULL OR ex.stale_since IS NULL` is only ever needed when the
    // filter has been moved off the match it belongs to.
    for (const [name, q] of Object.entries(ALL_QUERIES())) {
      expect(q, `${name}`).not.toMatch(/IS NULL OR \w+\.stale_since IS NULL/)
    }
  })

  test('asset labels are NOT stale-filtered, because assets are not findings', () => {
    const overview = attackSurfaceCypher()
    expect(overview).toMatch(/OPTIONAL MATCH \(a0:Subdomain\)\nWITH/)
  })
})

describe('the overview census', () => {
  test('it uses OPTIONAL MATCH, so one empty label does not empty the answer', () => {
    // A plain MATCH that finds nothing yields zero rows, which takes the whole
    // chained aggregation to zero rows: a project whose first label happens to
    // be empty would get no answer at all.
    const overview = attackSurfaceCypher()
    expect(overview).not.toMatch(/^MATCH /m)
    expect((overview.match(/OPTIONAL MATCH/g) ?? []).length).toBeGreaterThan(15)
  })

  test('it separates findings by severity, which is what makes it actionable', () => {
    const q = attackSurfaceCypher()
    for (const k of ['criticalVulnerabilities', 'highVulnerabilities', 'mediumVulnerabilities']) {
      expect(q).toContain(k)
    }
  })

  test('declared-only endpoints and their parameters are counted apart, on the shared predicate', () => {
    // An API specification can declare thousands of operations no tool ever
    // observed; counted as surface, they inflated endpoints by that much.
    const q = attackSurfaceCypher()
    expect(q).toContain(`OPTIONAL MATCH (a5:Endpoint) WHERE NOT ${DECLARED_ONLY('a5')}\n`)
    expect(q).toContain(`OPTIONAL MATCH (a5d:Endpoint) WHERE ${DECLARED_ONLY('a5d')}\n`)
    expect(q).toContain(
      `OPTIONAL MATCH (a6e:Endpoint)-[:HAS_PARAMETER]->(a6:Parameter) WHERE NOT ${DECLARED_ONLY('a6e')}\n`)
    expect(q).toContain(
      `OPTIONAL MATCH (a6f:Endpoint)-[:HAS_PARAMETER]->(a6p:Parameter) WHERE ${DECLARED_ONLY('a6f')}\n`)
    // A parameter several observed endpoints share is one parameter.
    expect(q).toContain('count(DISTINCT a6) AS parameters')
    expect(q).toContain('count(DISTINCT a6p) AS declaredParameters')
  })

  test('the response says which counts are observed and which only declared', async () => {
    h.execCypher.mockResolvedValue({ records: [{ endpoints: 7, declaredEndpoints: 10000 }] })
    const r = await getAttackSurfaceOverview(ctx(), 'p1')
    expect(r.surface).toMatchObject({ endpoints: 7, declaredEndpoints: 10000 })
    expect(r.notes.join(' ')).toMatch(/declaredEndpoints .* documented, not confirmed reachable/)
  })

  test('it returns the single aggregated row', async () => {
    h.execCypher.mockResolvedValue({ records: [{ subdomains: 12, criticalVulnerabilities: 2 }] })
    const r = await getAttackSurfaceOverview(ctx(), 'p1')
    expect(r.surface).toMatchObject({ subdomains: 12, criticalVulnerabilities: 2 })
  })

  test('no row at all is an error, not an empty surface', async () => {
    // The chained aggregation always produces exactly one row, including on an
    // empty project. None means the query did not run as written.
    h.execCypher.mockResolvedValue({ records: [] })
    await expect(getAttackSurfaceOverview(ctx(), 'p1')).rejects.toBeInstanceOf(McpToolError)
  })
})

describe('scope, ownership and dependency failures', () => {
  const calls: [string, (c: McpContext) => Promise<unknown>][] = [
    ['get_attack_surface_overview', c => getAttackSurfaceOverview(c, 'p1')],
    ['list_exploit_paths', c => listExploitPaths(c, 'p1')],
    ['get_blast_radius', c => getBlastRadius(c, 'p1')],
  ]

  test.each(calls)('%s needs recon:read', async (_n, call) => {
    await expect(call(ctx([]))).rejects.toBeInstanceOf(McpScopeError)
  })

  test.each(calls)('%s checks ownership before the graph', async (_n, call) => {
    h.findProject.mockResolvedValue({ id: 'p1', userId: 'someone-else' })
    await expect(call(ctx())).rejects.toBeInstanceOf(McpAccessDenied)
    expect(h.execCypher).not.toHaveBeenCalled()
  })

  test.each(calls)('%s reports a graph failure, never an empty answer', async (_n, call) => {
    h.execCypher.mockRejectedValue(new McpToolError('The graph service is unavailable.', 'agent_unreachable'))
    await expect(call(ctx())).rejects.toBeInstanceOf(McpToolError)
  })

  test.each(calls)('%s sends the resolved identity, never one from arguments', async (_n, call) => {
    await call(ctx())
    expect(h.execCypher).toHaveBeenCalledWith('owner', 'p1', expect.any(String))
  })
})

describe('the list views report their cap', () => {
  test('a full page is marked truncated', async () => {
    h.execCypher.mockResolvedValue({ records: Array.from({ length: 50 }, () => ({ cve: 'CVE-1' })) })
    const r = await listExploitPaths(ctx(), 'p1')
    expect(r.truncated).toBe(true)
    expect(r.limit).toBe(50)
  })

  test('a short page is not', async () => {
    h.execCypher.mockResolvedValue({ records: [{ cve: 'CVE-1' }] })
    expect((await getBlastRadius(ctx(), 'p1')).truncated).toBeUndefined()
  })

  test('the description of cisaKev does not overclaim', async () => {
    h.execCypher.mockResolvedValue({ records: [] })
    const notes = (await listExploitPaths(ctx(), 'p1')).notes.join(' ')
    expect(notes).toMatch(/not\s+that the CVE is on a public exploited list/)
  })
})

// REGRESSION (e2e finding: an empty ranking read as "nothing is exploitable").
// Both views start from (:Technology)-[:HAS_KNOWN_CVE]->(:CVE), so a project
// whose CVE lookup never ran answers zero rows however much it holds. Observed
// live on a project with 19 technologies and 215 vulnerabilities: both tools
// returned `returned: 0` and not one of their notes said why.
describe('an empty analytics answer explains itself', () => {
  test('list_exploit_paths says an empty result is not "nothing exploitable"', async () => {
    h.execCypher.mockResolvedValue({ records: [] })
    const r = await listExploitPaths(ctx(), 'p1')
    expect(r.returned).toBe(0)
    expect(r.notes.join(' ')).toMatch(/not the same as "nothing is exploitable"/)
    expect(r.notes.join(' ')).toMatch(/cveLookupEnabled/)
  })

  test('get_blast_radius says the same', async () => {
    h.execCypher.mockResolvedValue({ records: [] })
    const r = await getBlastRadius(ctx(), 'p1')
    expect(r.returned).toBe(0)
    expect(r.notes.join(' ')).toMatch(/not the same as "nothing is exploitable"/)
  })

  test('a populated answer does NOT carry the explanation', async () => {
    // It is an explanation of emptiness; on a real ranking it is noise.
    h.execCypher.mockResolvedValue({
      records: [{ technology: 'nginx', cveCount: 3, maxCvss: 9.8 }],
    })
    const r = await getBlastRadius(ctx(), 'p1')
    expect(r.notes.join(' ')).not.toMatch(/not the same as/)
  })
})

// The board's verdict, as the client report reads it: a person's False positive
// and a rule-resolved finding leave the counts; an AI-only false positive stays
// (its reviewer reads target-controlled text). The predicate's semantics are
// proven on a real graph in src/lib/triage/reportable.integration.test.ts; this
// pins every finding count here to that same text.
describe('the counts honour the Priority Board', () => {
  const FINDING_VARS: [string, string][] = [
    ['b0', 'criticalVulnerabilities'], ['b1', 'highVulnerabilities'],
    ['b2', 'mediumVulnerabilities'], ['b3', 'otherVulnerabilities'],
    ['b4', 'exposedSecrets'], ['b5', 'jsFindings'],
    ['b6', 'maliciousPackages'], ['b7', 'knownExploits'],
  ]

  test.each(FINDING_VARS)('%s (%s) carries the report predicate on its own match', (v, key) => {
    const lines = attackSurfaceCypher().split('\n')
    const i = lines.findIndex((l) => l.startsWith(`OPTIONAL MATCH (${v}:`))
    expect(i).toBeGreaterThanOrEqual(0)
    expect(lines[i]).toContain(reportCountable(v))
    expect(lines[i + 1]).toContain(`AS ${key}`)
  })

  test('a likely_noise High is out of the high bucket, an AI-only false positive is in', () => {
    // The bucket is exactly severity AND stale AND reportCountable, nothing else.
    expect(attackSurfaceCypher()).toContain(
      "OPTIONAL MATCH (b1:Vulnerability) WHERE b1.stale_since IS NULL AND " +
      `toLower(coalesce(b1.severity, '')) = 'high' AND ${reportCountable('b1')}\n`)
    expect(isReportCountable({ triage_status: 'likely_noise', triage_source: 'human' })).toBe(false)
    expect(isReportCountable({ triage_state: 'false_positive', triage_decided_by: 'review' })).toBe(true)
  })

  test('what the board set aside is counted separately, per bucket', () => {
    const q = attackSurfaceCypher()
    for (const [key, bucket] of [
      ['judgedFalsePositiveVulnerabilities', 'person_false_positive'],
      ['judgedDuplicateVulnerabilities', 'person_duplicate'],
      ['resolvedVulnerabilities', 'resolved'],
      ['aiFlaggedVulnerabilities', 'ai_flagged'],
    ]) {
      const line = q.split('\n').find((l, i, all) => all[i + 1]?.includes(`AS ${key}`))
      expect(line, key).toBeDefined()
      expect(line).toMatch(/^OPTIONAL MATCH \(\w+:Vulnerability\) WHERE \w+\.stale_since IS NULL AND /)
      const v = line!.match(/\((\w+):Vulnerability\)/)![1]
      expect(line).toContain(`${reportBucketCypher(v)} = '${bucket}'`)
    }
  })

  test('a known exploit a person judged false no longer marks a CVE as exploited', () => {
    for (const q of [EXPLOIT_PATHS_CYPHER, BLAST_RADIUS_CYPHER]) {
      expect(q).toContain(`WHERE ex.stale_since IS NULL AND ${reportCountable('ex')}\n`)
    }
  })

  test('agentDemonstrated counts the agent\'s demonstrated findings, on the agent module\'s own test', () => {
    // graph_db/agent_vulnerability.py defines the agent's proof once; the
    // census line is that text written out for its own variable.
    const agentModule = readFileSync(resolve(__dirname, '../../../../graph_db/agent_vulnerability.py'), 'utf8')
    expect(agentModule).toMatch(/^SOURCE = "agent"$/m)
    const proven = agentModule.match(/^PROVEN_CYPHER = f"(.*)"$/m)
    expect(proven, 'PROVEN_CYPHER not found').not.toBeNull()
    const agentTest = proven![1].replaceAll('{SOURCE}', 'agent').replaceAll('n.', 'b11.')

    const lines = attackSurfaceCypher().split('\n')
    const i = lines.findIndex((l) => l.startsWith('OPTIONAL MATCH (b11:Vulnerability)'))
    expect(i).toBeGreaterThanOrEqual(0)
    expect(lines[i]).toBe(
      `OPTIONAL MATCH (b11:Vulnerability) WHERE b11.stale_since IS NULL AND ${agentTest} AND ${reportCountable('b11')}`)
    expect(lines[i + 1]).toMatch(/count\(b11\) AS agentDemonstrated$/)
  })

  test('the overview says agentDemonstrated is inside the severity buckets and not a known exploit', async () => {
    const notes = (await getAttackSurfaceOverview(ctx(), 'p1')).notes.join(' ')
    expect(notes).toMatch(/agentDemonstrated/)
    expect(notes).toMatch(/already in the severity buckets/)
    expect(notes).toMatch(/not knownExploits/)
  })

  test('the tool says what it excluded and where it is counted', async () => {
    const r = await getAttackSurfaceOverview(ctx(), 'p1')
    const notes = r.notes.join(' ')
    expect(notes).toMatch(/a person judged a false positive/)
    expect(notes).toMatch(/judgedFalsePositiveVulnerabilities/)
    expect(notes).toMatch(/"Same as": the scanner finding is the one counted/)
    expect(notes).toMatch(/judgedDuplicateVulnerabilities/)
    expect(notes).toMatch(/AI review .* still counted/)
  })
})
