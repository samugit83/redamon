/**
 * The Cypher Insights and the client report share (Insights v2, plan §5.0).
 *
 * The report must never disagree with the page a person reads before sending
 * it, so the reads both surfaces count from live here once and both call them:
 * the asset counts of the report's overview (subdomains, IPs, endpoints,
 * certificates), the CVE associations, the technologies, the attack chains.
 * Every builder keys its anchored nodes on both tenant keys: `$uid` is the
 * project's OWNER (`auth.access.project.userId`, `Project.userId` in the
 * report), `$pid` the project. Project ids are unique, so the owner key changes
 * no number; it keeps a read inside its tenant even if one ever were not.
 *
 * Global reference nodes (`CVE`, `MitreData`, `Capec`) carry no tenant key and
 * are reached only through a tenant-scoped node.
 *
 * Neo4j integers arrive as `{low, high}`; `toNum` reads both shapes.
 */
import { agentCandidateConfirmedOrNA, notMuted } from '@/lib/graphMute'
import { DECLARED_ONLY } from '@/lib/declaredOnly'
import { currentDns } from '@/lib/graph/forwardDns'
import { ipVersionIs } from '@/lib/ipVersion'
import { MUTEABLE_FINDING_LABELS } from '@/lib/mcp/findingLabels'
import { dispositionCypher } from '@/lib/triage/disposition'
import { reportCountable } from '@/lib/triage/reportable'
import { BOARD_PARENT_RELS, boardHostCypher, decidedByCypher, personDecidedCypher, sectionCypher } from '@/lib/triage/boardCypher'
import { publicClientKeyCypher } from '@/lib/secrets/publicClientKeys'
import { COVERAGE_MODULES, COVERAGE_STATUSES } from '@/lib/coverageStamps'
import { AGENT_SOURCE, PROOF_DEFAULT_CONFIDENCE, PROOF_MIN_CONFIDENCE, PROOF_TYPES } from './vocab'

/** The tenant of a read: the project and its owner. */
export interface TenantKeys {
  pid: string
  uid: string
}

/** Labels shared by every project, keyed on their natural id only. */
export const REFERENCE_LABELS = Object.freeze(['CVE', 'MitreData', 'Capec'])

/** The eight finding labels as one label expression (`n:Vulnerability|Secret|...`). */
export const FINDING_LABEL_EXPR = MUTEABLE_FINDING_LABELS.join('|')

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/

function checked(v: string): string {
  if (!IDENTIFIER.test(v)) throw new Error(`not a Cypher identifier: ${v}`)
  return v
}

/** Both tenant keys on the node bound to `v`. */
export function tenant(v: string): string {
  checked(v)
  return `${v}.user_id = $uid AND ${v}.project_id = $pid`
}

/**
 * The counted set (plan §3): a finding of the project, not muted, not stale,
 * and not an agent lead the agent has yet to confirm. The cards, the report's
 * headline and every Insights chart count exactly this.
 */
export function counted(v: string): string {
  return `${tenant(v)} AND ${notMuted(v)} AND ${agentCandidateConfirmedOrNA(v)}`
}

/**
 * An unconfirmed agent lead, as the complement of the counted set's own WHERE:
 * a row whose predicate is null is dropped by that WHERE, so it is a lead here,
 * never a row in neither set. Mirrors `agent_lead` on the board row
 * (graph_db/mixins/recon/triage_mixin.py `_AGENT_LEAD`).
 */
export function agentLead(v: string): string {
  return `NOT coalesce(${agentCandidateConfirmedOrNA(v)}, false)`
}

export function toNum(val: unknown): number {
  if (val && typeof val === 'object' && 'low' in val) return Number((val as { low: number }).low)
  if (typeof val === 'number') return val
  if (typeof val === 'bigint') return Number(val)
  return 0
}

/** A nullable number: `null` stays null (an unknown is never zero). */
export function toNumOrNull(val: unknown): number | null {
  if (val === null || val === undefined) return null
  const n = toNum(val)
  return Number.isFinite(n) ? n : null
}

// ── Shared with the report: the asset counts ─────────────────────────────────

/**
 * Subdomains, the ones with a CURRENT forward resolution, and the distinct
 * addresses they resolve to. "Resolved" here means a current `RESOLVES_TO`, not
 * `Subdomain.status = 'resolved'` (DNS only, never probed): the surface route
 * shows the status buckets apart and labels them so.
 */
export function subdomainCountsCypher(): string {
  return `MATCH (s:Subdomain) WHERE ${tenant('s')}
     OPTIONAL MATCH (s)-[dnsr:RESOLVES_TO]->(i:IP) WHERE ${currentDns('dnsr')}
     RETURN count(DISTINCT s) AS total,
            count(DISTINCT CASE WHEN i IS NOT NULL THEN s END) AS resolved,
            count(DISTINCT i) AS uniqueIps`
}

export function ipCountsCypher(): string {
  return `MATCH (ip:IP) WHERE ${tenant('ip')}
     RETURN count(ip) AS total,
            count(CASE WHEN ${ipVersionIs('ip', 'ipv4')} THEN 1 END) AS ipv4,
            count(CASE WHEN ${ipVersionIs('ip', 'ipv6')} THEN 1 END) AS ipv6,
            count(CASE WHEN ip.is_cdn = true THEN 1 END) AS cdnCount,
            count(DISTINCT CASE WHEN ip.asn IS NOT NULL THEN ip.asn END) AS uniqueAsns,
            count(DISTINCT CASE WHEN ip.cdn_name IS NOT NULL THEN ip.cdn_name END) AS uniqueCdns`
}

/**
 * Base URLs, and the endpoints and parameters under them, observed apart from
 * declared-only (an endpoint known only from an API specification).
 */
export function endpointCountsCypher(): string {
  return `MATCH (b:BaseURL) WHERE ${tenant('b')}
     OPTIONAL MATCH (b)-[:HAS_ENDPOINT]->(e:Endpoint)
     OPTIONAL MATCH (e)-[:HAS_PARAMETER]->(p:Parameter)
     WITH b, e, p, ${DECLARED_ONLY('e')} AS declared
     RETURN count(DISTINCT b) AS baseUrls,
            count(DISTINCT CASE WHEN NOT declared THEN e END) AS endpoints,
            count(DISTINCT CASE WHEN NOT declared THEN p END) AS parameters,
            count(DISTINCT CASE WHEN declared THEN e END) AS declaredEndpoints,
            count(DISTINCT CASE WHEN declared THEN p END) AS declaredParameters`
}

/**
 * Certificates on a BaseURL or an IP (tlsx, OSINT and GVM anchor some on the
 * address), expiry read from the ISO `not_after`. The flags overlap: an expired
 * certificate can also be self-signed, so there is no "valid" remainder.
 */
export function certificateCountsCypher(): string {
  return `MATCH (c:Certificate) WHERE ${tenant('c')}
       AND ((:BaseURL {user_id: $uid, project_id: $pid})-[:HAS_CERTIFICATE]->(c)
         OR (:IP {user_id: $uid, project_id: $pid})-[:HAS_CERTIFICATE]->(c))
     WITH DISTINCT c,
          CASE WHEN c.not_after IS NOT NULL
               THEN datetime(replace(c.not_after, 'Z', '+00:00'))
               ELSE null END AS expiry
     RETURN count(c) AS total,
            count(CASE WHEN expiry IS NOT NULL AND expiry < datetime() THEN 1 END) AS expired,
            count(CASE WHEN expiry IS NOT NULL AND expiry >= datetime()
                            AND expiry < datetime() + duration('P30D') THEN 1 END) AS expiringSoon,
            count(CASE WHEN c.self_signed = true THEN 1 END) AS selfSigned,
            count(CASE WHEN c.mismatched = true THEN 1 END) AS mismatched`
}

export interface SubdomainCounts { total: number; resolved: number; uniqueIps: number }
export interface IpCounts {
  totalIps: number; ipv4: number; ipv6: number; cdnCount: number; uniqueAsns: number; uniqueCdns: number
}
export interface EndpointCounts {
  baseUrls: number; endpoints: number; parameters: number; declaredEndpoints: number; declaredParameters: number
}
export interface CertificateCounts {
  total: number; expired: number; expiringSoon: number; selfSigned: number; mismatched: number
}

type Rec = { get: (key: string) => unknown }

export function readSubdomainCounts(rec: Rec | undefined): SubdomainCounts {
  return rec
    ? { total: toNum(rec.get('total')), resolved: toNum(rec.get('resolved')), uniqueIps: toNum(rec.get('uniqueIps')) }
    : { total: 0, resolved: 0, uniqueIps: 0 }
}

export function readIpCounts(rec: Rec | undefined): IpCounts {
  return rec
    ? {
      totalIps: toNum(rec.get('total')), ipv4: toNum(rec.get('ipv4')), ipv6: toNum(rec.get('ipv6')),
      cdnCount: toNum(rec.get('cdnCount')), uniqueAsns: toNum(rec.get('uniqueAsns')), uniqueCdns: toNum(rec.get('uniqueCdns')),
    }
    : { totalIps: 0, ipv4: 0, ipv6: 0, cdnCount: 0, uniqueAsns: 0, uniqueCdns: 0 }
}

export function readEndpointCounts(rec: Rec | undefined): EndpointCounts {
  return rec
    ? {
      baseUrls: toNum(rec.get('baseUrls')), endpoints: toNum(rec.get('endpoints')), parameters: toNum(rec.get('parameters')),
      declaredEndpoints: toNum(rec.get('declaredEndpoints')), declaredParameters: toNum(rec.get('declaredParameters')),
    }
    : { baseUrls: 0, endpoints: 0, parameters: 0, declaredEndpoints: 0, declaredParameters: 0 }
}

export function readCertificateCounts(rec: Rec | undefined): CertificateCounts {
  return rec
    ? {
      total: toNum(rec.get('total')), expired: toNum(rec.get('expired')), expiringSoon: toNum(rec.get('expiringSoon')),
      selfSigned: toNum(rec.get('selfSigned')), mismatched: toNum(rec.get('mismatched')),
    }
    : { total: 0, expired: 0, expiringSoon: 0, selfSigned: 0, mismatched: 0 }
}

// ── Shared with the report: CVEs and attack chains ───────────────────────────

/**
 * Every CVE known for a technology of the project, one row per technology,
 * CVE, weakness and attack pattern. The report counts distinct `cveId`s; the
 * CVE tab counts the same CVEs.
 */
export function techCveRowsCypher(): string {
  return `MATCH (t:Technology)-[:HAS_KNOWN_CVE]->(c:CVE) WHERE ${tenant('t')}
     OPTIONAL MATCH (c)-[:HAS_CWE]->(m:MitreData)
     OPTIONAL MATCH (m)-[:HAS_CAPEC]->(cap:Capec)
     RETURN t.name AS tech, t.version AS techVersion,
            c.id AS cveId, c.cvss AS cvss, c.severity AS cveSeverity,
            m.cwe_id AS cweId, m.cwe_name AS cweName,
            cap.capec_id AS capecId, cap.name AS capecName, cap.severity AS capecSeverity
     ORDER BY c.cvss DESC`
}

/** How many distinct CVEs the project's technologies carry: the report's "Total CVEs". */
export function techCveCountCypher(): string {
  return `MATCH (t:Technology)-[:HAS_KNOWN_CVE]->(c:CVE) WHERE ${tenant('t')}
     RETURN count(DISTINCT c) AS total`
}

/**
 * One row per attack chain (grouped by the chain, not its title, so two
 * chains that share a title stay two): its steps, findings and failures. A chain id is
 * the agent's session id; the step is keyed on the chain's own tenant and the
 * project, so another project's step written under the same id never counts.
 * `HAS_STEP` links only the first step, so steps are read by `chain_id`.
 * `boardFindings` counts the distinct agent vulnerabilities the chain's
 * findings EVIDENCE that still stand (`standingAgentFinding`).
 */
export function chainListCypher(): string {
  return `MATCH (ac:AttackChain) WHERE ${tenant('ac')}
     OPTIONAL MATCH (step:ChainStep {chain_id: ac.chain_id, user_id: ac.user_id, project_id: $pid})
     WITH ac, collect(step) AS allSteps
     UNWIND CASE WHEN size(allSteps) = 0 THEN [null] ELSE allSteps END AS step
     OPTIONAL MATCH (step)-[:PRODUCED]->(f:ChainFinding)
     WITH ac, step, count(f) AS sf
     OPTIONAL MATCH (step)-[:FAILED_WITH]->(fail:ChainFailure)
     WITH ac, step, sf, count(fail) AS sfl
     WITH ac, count(step) AS steps, sum(sf) AS findings, sum(sfl) AS failures
     OPTIONAL MATCH (bf:ChainFinding {chain_id: ac.chain_id, user_id: ac.user_id, project_id: $pid})-[:EVIDENCES]->(bv)
       WHERE ${standingAgentFinding('bv')}
     RETURN ac.chain_id AS chainId, ac.title AS title, ac.status AS status,
            steps, findings, failures, count(DISTINCT bv) AS boardFindings`
}

/**
 * The agent finding a chain finding is "on the board as": the agent's own
 * Vulnerability, unmuted, not judged false by a person and not resolved. One
 * rule for every "on the board" count, so the report's chain section and
 * Insights' Chains tab never disagree. `v` is reached through EVIDENCES from a
 * tenant-keyed ChainFinding.
 */
export function standingAgentFinding(v: string): string {
  checked(v)
  return `${v}:Vulnerability AND ${v}.source = '${AGENT_SOURCE}' AND ${notMuted(v)} AND ${reportCountable(v)}`
}

// ── Shared with the report: technologies and headers ─────────────────────────

/**
 * The technologies observed on the project, through every writer the schema
 * names: wappalyzer attributes them per Endpoint (the common case), httpx per
 * BaseURL, nmap per Service or Port, GVM per Port or IP. Reading BaseURL alone
 * missed most of them. One row per Technology node, with its known CVEs.
 */
export function observedTechnologiesCypher(): string {
  return `MATCH (h:Endpoint|BaseURL|Service|Port|IP)-[:USES_TECHNOLOGY|HAS_TECHNOLOGY]->(t:Technology) WHERE ${tenant('h')}
     WITH DISTINCT t
     OPTIONAL MATCH (t)-[:HAS_KNOWN_CVE]->(c:CVE)
     RETURN t.name AS name, t.version AS version, count(DISTINCT c) AS cveCount
     ORDER BY cveCount DESC, name ASC`
}

/** Response headers, per Endpoint (the common case) and per BaseURL, each Header node once. */
export function securityHeadersCypher(): string {
  return `MATCH (x:Endpoint|BaseURL)-[:HAS_HEADER]->(h:Header) WHERE ${tenant('x')}
     WITH DISTINCT h
     RETURN h.name AS name, COALESCE(h.is_security_header, false) AS isSecurity, count(h) AS count
     ORDER BY count DESC`
}

// ── Insights only: the summary ───────────────────────────────────────────────

/** The chains the report lists: an AttackChain with a title (reportData queryAttackChains filters untitled rows). */
export function chainCountCypher(): string {
  return `MATCH (ac:AttackChain) WHERE ${tenant('ac')} AND coalesce(ac.title, '') <> '' RETURN count(ac) AS chains`
}

/**
 * The counted set grouped the board's way (plan §5.1): section, ranked tier,
 * who set the final values, and the disposition, in one pass. `decided` is
 * null on a row no run scored and no person decided: it decided nothing. The
 * board blocks (sections, tiers, decided-by) leave the route only with
 * triage:read; reportable tiers and public keys are graph data.
 */
export function boardGroupingCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
     WITH n, ${sectionCypher('n')} AS section, ${decidedByCypher('n')} AS decidedBy,
          ${personDecidedCypher('n')} AS person, coalesce(n.triage_run_id, '') AS run,
          coalesce(n.triage_tier, '') AS tier, ${dispositionCypher('n')} AS disposition,
          ${publicClientKeyCypher('n')} AS publicKey
     RETURN section, CASE WHEN section = 0 THEN tier END AS tier,
            CASE WHEN run <> '' OR person THEN decidedBy END AS decided,
            run <> '' AS scored, disposition, publicKey, count(*) AS c`
}

/**
 * The three groups the counts leave out, disjoint by construction: muted
 * (whatever else holds), else no longer reported, else an unconfirmed lead.
 */
export function notCountedCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${tenant('n')}
     RETURN count(CASE WHEN n:Muted THEN 1 END) AS muted,
            count(CASE WHEN NOT n:Muted AND n.stale_since IS NOT NULL THEN 1 END) AS stale,
            count(CASE WHEN ${notMuted('n')} AND ${agentLead('n')} THEN 1 END) AS leads`
}

/**
 * Every finding of the eight labels exactly once, by label (the Overview's
 * flow): muted, else no longer reported, else an agent lead, else its
 * disposition. Its columns equal `notCountedCypher` and the disposition cards.
 */
export function flowCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${tenant('n')}
     WITH [l IN labels(n) WHERE l IN $findingLabels][0] AS label,
          CASE WHEN n:Muted THEN 'muted'
               WHEN n.stale_since IS NOT NULL THEN 'stale'
               WHEN ${agentLead('n')} THEN 'leads'
               ELSE ${dispositionCypher('n')} END AS bucket
     RETURN label, bucket, count(*) AS c`
}

/** Per module, the project's BaseURLs by coverage status (graph_db/coverage_stamps.py COVERAGE_SUMMARY_CYPHER). */
export function coverageCypher(): string {
  const count = (module: string, bucket: string) => {
    // A live host is one http_probe answered; a module that left it unstamped never looked at it.
    const test = bucket === 'not_scanned'
      ? `b.${module}_status IS NULL AND b.source = 'http_probe'`
      : `b.${module}_status = '${bucket}'`
    return `sum(CASE WHEN ${test} THEN 1 ELSE 0 END) AS ${module}_${bucket}`
  }
  const cols = COVERAGE_MODULES.flatMap(m => [...COVERAGE_STATUSES, 'not_scanned'].map(b => count(m.key, b)))
  return `MATCH (b:BaseURL) WHERE ${tenant('b')} RETURN ${cols.join(', ')}`
}

/** What the last full recon run of each org domain could not check (domain_mixin update_graph_coverage). */
export function reconGapsCypher(): string {
  return `MATCH (d:Domain) WHERE ${tenant('d')} AND d.recon_coverage_at IS NOT NULL
     RETURN d.name AS domain, d.recon_coverage_gaps AS gaps,
            size(coalesce(d.recon_skipped_hosts, [])) AS skippedHosts,
            coalesce(d.recon_nuclei_truncated, false) AS nucleiTruncated`
}

// ── Insights only: CVEs ──────────────────────────────────────────────────────

/** A ChainFinding that proves what it touches (score_model.is_proven, fact_queries "proof"). */
export function proofChainFinding(cf: string): string {
  checked(cf)
  return `${cf}.finding_type IN [${PROOF_TYPES.map(t => `'${t}'`).join(', ')}] ` +
    `AND coalesce(toInteger(${cf}.confidence), ${PROOF_DEFAULT_CONFIDENCE}) >= ${PROOF_MIN_CONFIDENCE}`
}

/**
 * The CVEs proven on this target, read the way the score model reads proof:
 * a GVM active check that exploited it, or a proof-grade agent finding about
 * it. Neither filters mutes (fact_queries "proof" and "confirmed_exploits" do not).
 */
export function provenCvesCypher(): string {
  return `CALL {
       MATCH (ex:ExploitGvm)-[:EXPLOITED_CVE]->(c:CVE) WHERE ${tenant('ex')}
       RETURN c.id AS id
       UNION
       MATCH (cf:ChainFinding)-[:FINDING_RELATES_CVE]->(c:CVE) WHERE ${tenant('cf')} AND ${proofChainFinding('cf')}
       RETURN c.id AS id
     }
     RETURN collect(DISTINCT id) AS proven`
}

/**
 * Every CVE id a counted finding names, by edge or by any of the four
 * properties the writers use (fact_queries.py concatenates the same four).
 * A citation from an excluded finding is listed but raises no grade.
 */
export function cveCitationsCypher(): string {
  return `MATCH (v:${FINDING_LABEL_EXPR}) WHERE ${counted('v')}
     WITH v, ${dispositionCypher('v')} AS disposition,
          [(v)-[:INCLUDES_CVE|HAS_CVE|EXPLOITED_CVE]->(c:CVE) | c.id]
            + coalesce(v.cve_ids, []) + coalesce(v.cves, []) + coalesce(v.aliases, [])
            + CASE WHEN v.cve_id IS NULL THEN [] ELSE [v.cve_id] END AS ids
     UNWIND ids AS raw
     WITH DISTINCT v, disposition, toUpper(trim(toString(raw))) AS cve
     WHERE cve STARTS WITH 'CVE-'
     WITH cve, disposition, v ORDER BY v.triage_priority_score DESC
     RETURN cve,
            count(CASE WHEN disposition <> 'excluded' THEN 1 END) > 0 AS scannerHit,
            collect({findingId: coalesce(v.id, v.finding_id),
                     label: [l IN labels(v) WHERE l <> 'Muted'][0],
                     source: v.source, disposition: disposition})[0..5] AS citedBy
     LIMIT $citationCap`
}

/**
 * The CVEs known for the project's technologies, one row each with the
 * technologies that carry it (display ids only, never a key) and its first
 * weakness. Intel is cached on the global CVE node; it is read only with
 * `intel_at` (the route nulls it otherwise).
 */
export function cveRowsCypher(): string {
  return `MATCH (t:Technology)-[:HAS_KNOWN_CVE]->(c:CVE) WHERE ${tenant('t')}
     WITH c, collect(DISTINCT last(split(elementId(t), ':'))) AS techIds
     OPTIONAL MATCH (c)-[:HAS_CWE]->(m:MitreData)
     WITH c, techIds, collect(m)[0] AS m
     RETURN c.id AS id, c.cvss AS cvss, c.severity AS severity, c.kev AS kev,
            c.epss_score AS epss, c.has_poc AS hasPoc, c.has_template AS hasTemplate,
            toString(c.intel_at) AS intelAt, m.cwe_id AS cwe, m.cwe_name AS cweName, techIds
     ORDER BY c.id
     LIMIT $cveCap`
}

/** Where a technology node's host-bearing writers were observed. */
export const TECH_OBSERVERS = 'Endpoint|BaseURL|Service|Port|IP'
export const TECH_RELS = 'USES_TECHNOLOGY|HAS_TECHNOLOGY'

/**
 * Each technology of the project, where it was observed (the hosts of every
 * writer the schema names, not BaseURL alone) and how many CVEs it carries.
 */
export function techHostsCypher(): string {
  return `MATCH (t:Technology) WHERE ${tenant('t')}
     OPTIONAL MATCH (h:${TECH_OBSERVERS})-[:${TECH_RELS}]->(t) WHERE ${tenant('h')}
     WITH t, collect(DISTINCT coalesce(h.baseurl, h.url, h.address,
            head([(ip:IP)-[:HAS_PORT]->(h) | ip.address]),
            head([(ip2:IP)-[:HAS_PORT]->(:Port)-[:RUNS_SERVICE]->(h) | ip2.address]))) AS seen
     RETURN last(split(elementId(t), ':')) AS techNodeId, t.name AS name, t.version AS version,
            seen[0..$hostCap] AS hosts, size(seen) AS hostCount,
            COUNT { (t)-[:HAS_KNOWN_CVE]->(:CVE) } AS cves`
}

/**
 * The counted findings whose STORED tier rule is "proven" (the basis the
 * Reportable card counts on), each with where its proof came from, the way
 * score_model.is_proven finds it. Names and locations only, never a
 * display-only property.
 */
export function proofEvidenceCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
       AND coalesce(n.triage_tier_rule, '') = 'proven'
     WITH n, ${dispositionCypher('n')} AS disposition WHERE disposition <> 'excluded'
     OPTIONAL MATCH (cf:ChainFinding)-[:CONFIRMS]->(n) WHERE ${tenant('cf')} AND ${proofChainFinding('cf')}
     WITH n, collect(cf)[0] AS cf
     RETURN coalesce(n.id, n.finding_id) AS findingId,
            [l IN labels(n) WHERE l <> 'Muted'][0] AS label,
            last(split(elementId(n), ':')) AS nodeId,
            coalesce(n.name, n.title, n.detector_name, n.secret_type, n.type, '') AS title,
            coalesce(n.triage_host, n.matched_at, n.url, n.endpoint, n.target_ip, '') AS target,
            n:ExploitGvm AS gvm, cf.finding_type AS cfType, cf.title AS cfTitle,
            toLower(coalesce(n.validation_status, '')) = 'validated' AND NOT ${publicClientKeyCypher('n')} AS validated,
            toLower(coalesce(n.verdict, '')) = 'malicious'
              OR toUpper(coalesce(n.finding_id, n.id, '')) STARTS WITH 'MAL-' AS malicious,
            n.source = '${AGENT_SOURCE}' AND coalesce(n.agent_proven, false) = true AS agentProven,
            n.agent_proof_type AS agentProofType,
            [(n)-[:INCLUDES_CVE|HAS_CVE|EXPLOITED_CVE]->(c:CVE) | c.id]
              + coalesce(n.cve_ids, []) + coalesce(n.cves, []) AS cves
     ORDER BY coalesce(n.triage_priority_score, 0) DESC, findingId
     LIMIT $evidenceCap`
}

/**
 * The RedAmon agent's own counted findings, and how many of them are
 * reportable: the Reportable card's "N found by the RedAmon agent" line.
 */
export function agentFindingsCypher(): string {
  return `MATCH (n:Vulnerability) WHERE ${counted('n')} AND n.source = '${AGENT_SOURCE}'
     WITH ${dispositionCypher('n')} AS disposition
     RETURN count(*) AS total, count(CASE WHEN disposition = 'reportable' THEN 1 END) AS reportable`
}

// ── Insights only: the Findings tab's charts ─────────────────────────────────

/**
 * The counted set by section, ranked tier, disposition, label, source, who
 * set the final values, and the review verdict of a scored row: the tier ×
 * disposition, finding types, sources and "who set the final rank" charts.
 */
export function findingsFacetsCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
     WITH n, ${sectionCypher('n')} AS section, ${decidedByCypher('n')} AS decidedBy,
          ${personDecidedCypher('n')} AS person, coalesce(n.triage_run_id, '') AS run,
          ${dispositionCypher('n')} AS disposition
     RETURN section, CASE WHEN section = 0 THEN coalesce(n.triage_tier, '') END AS tier, disposition,
            [l IN labels(n) WHERE l <> 'Muted'][0] AS label, coalesce(n.source, '') AS source,
            CASE WHEN run <> '' OR person THEN decidedBy END AS decided,
            CASE WHEN run <> '' AND coalesce(n.triage_ai_verdict, '') IN ['real', 'doubtful', 'unclear', 'false_positive']
                 THEN n.triage_ai_verdict END AS verdict,
            count(*) AS c`
}

/** The board row's host: the model's host, else the finding's parent asset (triage_mixin _board_row). */
function withBoardHost(): string {
  return `OPTIONAL MATCH (parent)-[:${BOARD_PARENT_RELS}]-(n)
     WITH n, disposition, head(collect(parent)) AS parent
     WITH n, disposition, ${boardHostCypher('n', 'parent')} AS host`
}

/** The ranked findings with the highest final scores, with their final factors (top $scatterCap). */
export function scatterCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')} AND ${sectionCypher('n')} = 0
     WITH n, '' AS disposition
     ORDER BY coalesce(n.triage_priority_score, 0) DESC, coalesce(n.id, n.finding_id)
     LIMIT $scatterCap
     ${withBoardHost()}
     RETURN coalesce(n.id, n.finding_id) AS id, [l IN labels(n) WHERE l <> 'Muted'][0] AS label,
            last(split(elementId(n), ':')) AS nodeId, n.triage_factors AS factors, coalesce(n.triage_tier, '') AS tier,
            coalesce(n.name, n.title, n.detector_name, n.secret_type, n.type, '') AS name, host,
            coalesce(n.triage_priority_score, 0) AS score`
}

/** Ranked final scores in 5-point bins (a tier band is 25 points, so no bin straddles two tiers). */
export function histogramCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')} AND ${sectionCypher('n')} = 0
     WITH toFloat(coalesce(n.triage_priority_score, 0)) AS score
     RETURN CASE WHEN score >= 95 THEN 19 WHEN score < 0 THEN 0 ELSE toInteger(floor(score / 5)) END AS bin, count(*) AS c`
}

/** Leaked secrets' validation, per label (the two value sets differ: vocab.secretBucket reads them). */
export function secretValidationCypher(): string {
  return `MATCH (n:Secret|MultiscannerFinding) WHERE ${counted('n')}
     RETURN [l IN labels(n) WHERE l IN ['Secret', 'MultiscannerFinding']][0] AS label,
            toLower(trim(coalesce(n.validation_status, ''))) AS status,
            n.validated_at IS NOT NULL AS checkedAt,
            CASE WHEN toLower(coalesce(n.validation_status, '')) = 'invalid'
                 THEN toLower(toString(coalesce(n.validation_info, ''))) END AS info,
            count(*) AS c`
}

/**
 * Fix groups: scored, counted rows not excluded and not in the likely-false-
 * positive section, by triage_group_key (a run writes it) and disposition, with
 * the group's fix text (a builtin review writes it) and its best finding.
 */
export function fixGroupsCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
       AND coalesce(n.triage_run_id, '') <> '' AND coalesce(n.triage_group_key, n.triage_cluster_id, '') <> ''
       AND NOT (coalesce(n.triage_state, 'open') = 'false_positive' OR coalesce(n.triage_status, '') = 'likely_noise')
     WITH n, ${dispositionCypher('n')} AS disposition
     WHERE disposition <> 'excluded'
     ${withBoardHost()}
     WITH coalesce(n.triage_group_key, n.triage_cluster_id) AS key, disposition, n, host
     ORDER BY coalesce(n.triage_priority_score, 0) DESC, coalesce(n.id, n.finding_id)
     WITH key, disposition, collect(n) AS rows, collect(DISTINCT host) AS hosts
     RETURN key, disposition, size(rows) AS c,
            [r IN rows WHERE coalesce(r.triage_fix_lever, '') <> '' | r.triage_fix_lever][0] AS fix,
            coalesce(rows[0].id, rows[0].finding_id) AS bestId,
            [l IN labels(rows[0]) WHERE l <> 'Muted'][0] AS bestLabel,
            coalesce(rows[0].triage_priority_score, 0) AS bestScore, hosts
     LIMIT $groupCap`
}

/** Open work per host: counted findings that are not excluded, by the board row's own host. */
export function openHostsCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
     WITH n, ${dispositionCypher('n')} AS disposition
     WHERE disposition <> 'excluded'
     ${withBoardHost()}
     RETURN host, disposition, count(*) AS c`
}

/** The size of the proof-evidence set, uncapped (the Overview's "proof recorded on the target"). */
export function proofEvidenceCountCypher(): string {
  return `MATCH (n:${FINDING_LABEL_EXPR}) WHERE ${counted('n')}
       AND coalesce(n.triage_tier_rule, '') = 'proven' AND ${dispositionCypher('n')} <> 'excluded'
     RETURN count(n) AS total`
}

/** The finding label expression and the counted set, re-exported for the routes. */
export { MUTEABLE_FINDING_LABELS }
