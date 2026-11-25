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
 * One row per attack chain: its steps, findings and failures. A chain id is
 * the agent's session id; the step is keyed on the chain's own tenant and the
 * project, so another project's step written under the same id never counts.
 * `HAS_STEP` links only the first step, so steps are read by `chain_id`.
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
     RETURN ac.title AS title, ac.status AS status,
            count(step) AS steps, sum(sf) AS findings, sum(sfl) AS failures`
}

/** The finding label expression and the counted set, re-exported for the routes. */
export { MUTEABLE_FINDING_LABELS }
