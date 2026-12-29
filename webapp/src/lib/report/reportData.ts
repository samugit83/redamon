/**
 * Report Data Layer - gathers all Neo4j graph + PostgreSQL data for report generation.
 * Reuses query patterns from analytics routes but runs them in a single session.
 */

import prisma from '@/lib/prisma'
import { codeLocationList, readEvidenceBasis, type EvidenceBasis } from '@/lib/codeLocations'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { RISK_TOP_N, projectRisk } from '@/lib/projectRisk'
import { notMuted, agentCandidateConfirmedOrNA } from '@/lib/graphMute'
import { type JudgedFindingCounts, queryJudgedFindings, reportCountable } from '@/lib/triage/reportable'
import { type DispositionSummary, inSeverityBreakdown, queryDispositionSummary } from '@/lib/triage/disposition'
import { DECLARED_ONLY } from '@/lib/declaredOnly'
import { publicClientKeyCypher } from '@/lib/secrets/publicClientKeys'
import { githubSecretCounts, githubSecretCountsCypher } from '@/lib/secrets/githubSecretCounts'
import { type CoverageGap, currentScanRoots, gapInScope } from '@/lib/scanCoverage'
import type { Project, Remediation } from '@prisma/client'
import { corroborateAttackFindings } from './aiAttackFindings'
import type { AiAttackFindingRecord, RawAttackRow } from './aiAttackFindings'
import {
  AGENT_FINDING_SOURCE, AGENT_SOURCE, chainTargetsCypher, dedupedExploitCount, offBoardExploitSuccesses,
  readChainTargets, successFlags, summarizeAgentVulnerabilities, type AgentVulnerabilitySummary,
} from './agentFindings'
import { MUTEABLE_FINDING_LABELS } from '@/lib/mcp/findingLabels'
import { currentDns } from '@/lib/graph/forwardDns'
import { secretTail } from '@/lib/secrets/secretTail'
import type { IpHostnamePolicyFields } from '@/lib/scopeGroups'
import { admittedByCurrentPolicy } from '@/lib/ipHostnamePreview'
import {
  certificateCountsCypher, chainListCypher, endpointCountsCypher, ipCountsCypher, observedTechnologiesCypher,
  readCertificateCounts, readEndpointCounts, readIpCounts, readSubdomainCounts, securityHeadersCypher,
  standingAgentFinding, subdomainCountsCypher, techCveRowsCypher,
} from '@/lib/insights/queries'

// ── Helpers ──────────────────────────────────────────────────────────────────

function toNum(val: unknown): number {
  if (val && typeof val === 'object' && 'low' in val) return (val as { low: number }).low
  return typeof val === 'number' ? val : 0
}

/** A result row as a report query reads it: a neo4j Record and a test's fake both fit. */
interface ReportRecord { get(key: string): unknown }

interface ReportSession {
  run(query: string, params: Record<string, unknown>): Promise<{ records: ReportRecord[] }>
}

/** Run a query function with its own Neo4j session, auto-closing when done. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function withSession<T>(fn: (session: any) => Promise<T>): Promise<T> {
  const session = getGraphSession()
  try {
    return await fn(session)
  } finally {
    await session.close()
  }
}

// ── Types ────────────────────────────────────────────────────────────────────

export interface VulnFinding {
  name: string
  severity: string
  source: string
  category: string | null
  cvssScore: number | null
  matchedAt: string | null
  host: string | null
  targetIp: string | null
  targetPort: number | null
  target: string | null
  parentType: string | null
  endpointPath: string | null
  paramName: string | null
  findingSource: string
  /** The RedAmon agent's own findings only (source 'agent'); absent on every other row. */
  agentProven?: boolean
  personConfirmed?: boolean
  agentParameter?: string | null
  agentHttpMethod?: string | null
  cveIds?: string[]
  /** White-box only: verified places in the attached source (lib/codeLocations.ts). */
  agentCodeLocations?: string[]
  agentEvidenceBasis?: EvidenceBasis | null
}

export interface CveChain {
  tech: string
  techVersion: string | null
  cveId: string
  cvss: number | null
  cveSeverity: string | null
  cweId: string | null
  cweName: string | null
  capecId: string | null
  capecName: string | null
  capecSeverity: string | null
}

export interface ExploitRecord {
  name: string
  severity: string
  targetIp: string | null
  targetPort: number | null
  cvssScore: number | null
  cisaKev: boolean | null
  evidence: string | null
  cveIds: string[]
}

export interface AttackChainSummary {
  title: string
  status: string
  steps: number
  findings: number
  failures: number
  /** The agent vulnerabilities this chain's findings are on the board as; absent from older data. */
  boardFindings?: number
}

export interface ExploitSuccess {
  title: string
  targetIp: string | null
  targetPort: number | null
  module: string | null
  evidence: string | null
  attackType: string | null
  cveIds: string[]
  /** The agent vulnerability this success is on the Priority Board as, when it still stands. */
  boardFinding?: string | null
  /** It promoted to an agent vulnerability or confirms a scanner finding: the legacy risk sum counts that finding. */
  onBoard?: boolean
  /** It confirms a scanner finding (shown as such when it is on the board as no agent finding). */
  confirms?: boolean
  /** Left out of "Confirmed Exploits": that count already holds it (the demonstrated agent finding, the GVM
   *  exploit), or a person dismissed (a run resolved) the finding it is tied to. */
  countedElsewhere?: boolean
}

export interface TrufflehogFindingRecord {
  detectorName: string
  /** Raw TruffleHog bool. Prefer validationStatus: `verified: false` conflates
   *  "the API said it is dead" with "we never checked". */
  verified: boolean
  validationStatus: string | null
  source: string | null
  findingKind: string | null
  redacted: string | null
  /** Generalises the old `repository`: a repo, image, bucket, model or endpoint. */
  asset: string | null
  /** Generalises the old `file`: a file path, layer path, object key or URL. */
  location: string | null
  commit: string | null
  line: number | null
  link: string | null
  // Deprecated aliases, kept one release for templates not yet migrated.
  repository: string | null
  file: string | null
}

export interface TrufflehogSourceSummary {
  source: string
  target: string | null
  status: string | null
  total: number
  live: number
  assets: number
}

export interface SecretRecord {
  secretType: string
  severity: string
  source: string
  sourceUrl: string | null
  sample: string | null
  validationStatus: string | null
  confidence: string | null
  keyType: string | null
}

export interface AiSurfaceRecord {
  baseUrl: string
  path: string
  interfaceType: string             // llm-chat / llm-completion / etc.
  isRagIngest: boolean
  promptInjectableParams: string[]  // names of params with is_ai_prompt_injectable=true
  hasPromptParams: boolean
}

// Cross-tool corroboration lives in a dependency-free module so it is unit-
// testable without the DB layer (§9). Re-exported for existing consumers.
export type { AiAttackFindingRecord, RawAttackRow }

export interface JsReconFindingRecord {
  findingType: string
  severity: string
  confidence: string | null
  title: string
  detail: string | null
  evidence: string | null
  sourceUrl: string | null
}

/**
 * Web hosts by what JS Recon did on them in its last run, from the BaseURL
 * coverage stamps. `notScanned` counts live hosts it never looked at; it means
 * something only when `recorded` (some host carries a stamp).
 */
export interface JsReconCoverage {
  recorded: boolean
  complete: number
  partial: number
  noInput: number
  failed: number
  notScanned: number
  failedReasons: { reason: string; hosts: number }[]
  partialReasons: { reason: string; hosts: number }[]
}

export interface SupplyChainFindingRecord {
  purl: string
  name: string | null
  version: string | null
  ecosystem: string | null
  verdict: string
  sourceTool: string | null
  advisoryId: string | null
  severity: string | null
  title: string | null
  baseUrl: string | null
}

export interface GraphqlFindingRecord {
  endpoint: string
  vulnerabilityType: string   // native: 'graphql_introspection_enabled' | 'graphql_sensitive_data_exposure'
                              // graphql-cop: 'graphql_alias_overloading', 'graphql_batch_query_allowed', etc.
  severity: string
  source: 'graphql_scan' | 'graphql_cop' | string
  title: string
  description: string | null
  evidence: string | null     // JSON blob
  curlVerify: string | null   // graphql-cop cURL reproducer (extracted from evidence JSON)
}

export interface GraphqlEndpointRecord {
  url: string
  introspectionEnabled: boolean
  schemaExtracted: boolean
  queriesCount: number
  mutationsCount: number
  subscriptionsCount: number
  schemaHash: string | null
}

export interface ThreatPulseRecord {
  name: string
  adversary: string | null
  malwareFamilies: string[]
  attackIds: string[]
  tlp: string | null
  targetedCountries: string[]
  ipAddress: string | null
}

export interface VhostSniFindingRecord {
  hostname: string
  ip: string | null
  port: number | null
  layer: 'L7' | 'L4' | 'both' | string
  type: string
  severity: string
  internalPatternMatch: string | null
  baselineStatus: number | null
  baselineSize: number | null
  observedStatus: number | null
  observedSize: number | null
  sizeDelta: number | null
  description: string | null
  firstSeen: string | null
  lastSeen: string | null
}

export interface TlsCertificateRecord {
  subjectCn: string | null
  issuer: string | null
  sanCount: number
  notAfter: string | null
  expired: boolean
  selfSigned: boolean
  mismatched: boolean
  wildcard: boolean
  source: string | null
}

export interface WebCachePoisonFindingRecord {
  endpoint: string
  cacheHeader: string | null
  cacheParam: string | null
  cacheImpact: string
  cacheTechnique: string
  severity: string
  confidence: number | null
  confidenceTier: string
  sourceEngine: string | null
  pocLink: string | null
  description: string | null
}

export interface MalwareRecord {
  hash: string
  hashType: string | null
  fileType: string | null
  fileName: string | null
  source: string | null
  ipAddress: string | null
}

export type { JudgedFindingCounts }

/** One IP map the subdomain query collects; every key is null when the subdomain resolved to none. */
type RawIpMap = Record<'address' | 'version' | 'isCdn' | 'cdnName' | 'ownership', unknown>

export interface SubdomainMapping {
  subdomain: string
  ips: { address: string; version: string | null; isCdn: boolean; cdnName: string | null; ownership: string | null }[]
  openPorts: number
}

export interface IpMapping {
  ip: string
  version: string | null
  isCdn: boolean
  cdnName: string | null
  asn: string | null
  /** IP attribution tag: shared_edge | dedicated | unknown; null when no run attributed it. */
  ownership: string | null
  /** Hostnames scanned on this IP that the project's current policy still
   *  admits; never a placeholder label. */
  hostnames: string[]
  /** Hostnames recorded as seen on this IP (ExternalDomain SEEN_ON), not scanned. */
  recordedCount: number
  /** The first five of them, by name. */
  recordedSample: string[]
  openPorts: number
}

/** The policy fields the IP Target Map reads from the project row. */
export type HostnamePolicyRow = IpHostnamePolicyFields & { ipMode?: boolean | null }

// One implementation of the design §6.3 filter, shared with the preview route.
export { admittedByCurrentPolicy }

/** A placeholder label (`203-0-113-10`) has no dot; every scanned hostname has
 *  a registrable domain, so it has one. */
const isHostname = (name: unknown): name is string => typeof name === 'string' && name.includes('.')

export interface ReportData {
  project: Project
  remediations: Remediation[]
  generatedAt: string

  /** Recon coverage limitations (circuit breakers): finding sources a run could
   *  not fully re-check this scan. Empty when coverage was clean or unrecorded.
   *  Rendered as escaped text by the report route. */
  coverageLimitations: { source: string; reason: string }[]

  /** Which RoE document this report describes, and whether it changed after the
   *  newest scan: the report reads the live row, so a RoE replaced after the
   *  scans would otherwise be printed as the terms those scans ran under. */
  roeProvenance?: RoeProvenance | null

  /** Every unmuted finding by disposition (reportable / candidate / info /
   *  excluded), the report's headline. Null when it could not be read, and
   *  absent from data built before it existed: the template then keeps the
   *  older "Total Findings" headline rather than printing zeros. */
  disposition?: DispositionSummary | null

  // Graph Overview
  graphOverview: {
    totalNodes: number
    nodeCounts: { label: string; count: number }[]
    /** Findings suppressed as noise. Excluded from every count and table in
     *  the report; surfaced only as these numbers, so the reader knows the
     *  assessment's scope without the noise being reprinted. */
    suppressedCount: number
    /** ...of which a person muted: a judgement of that finding, or of a
     *  batch of them when chosen through Multi mute (next field). */
    suppressedByPeople: number
    /** ...the part of `suppressedByPeople` a person confirmed in bulk from
     *  Multi mute's AI suggestions: never presented as reviewed one by one. */
    suppressedByMultiMute: number
    /** ...of which an external agent muted over MCP, on the operator's token.
     *  Never presented to a client as a person's judgement. */
    suppressedByAgents: number
    /** ...of which a project node-filter rule muted: a policy, not a judgement. */
    suppressedByRules: number
    /** The rules behind `suppressedByRules`, largest first. Names are operator
     *  input and are escaped by the template. */
    suppressedRules: { name: string; count: number }[]
    /** Unmuted findings the Priority Board judged, so never in the counts above
     *  (a person's False positive, or resolved by a rule), and AI-only false
     *  positives, which ARE still counted. Null when they could not be read:
     *  the template then prints no line rather than a made-up 0. */
    judged: JudgedFindingCounts | null
    subdomainStats: { total: number; resolved: number; uniqueIps: number }
    endpointCoverage: { baseUrls: number; endpoints: number; parameters: number; declaredEndpoints?: number; declaredParameters?: number }
    certificateHealth: { total: number; expired: number; expiringSoon: number; selfSigned: number; mismatched: number }
    infrastructureStats: {
      totalIps: number; ipv4: number; ipv6: number
      cdnCount: number; uniqueAsns: number; uniqueCdns: number
    }
    subdomainMappings: SubdomainMapping[]
    ipMappings: IpMapping[]
    /** Hostnames on target IPs, distinct across IPs: recorded (not scanned) and
     *  scanned under the current policy. Absent from data built before it. */
    ipHostnames?: { recorded: number; scanned: number }
  }

  // Attack Surface
  attackSurface: {
    services: { service: string; port: number; count: number }[]
    ports: { port: number; protocol: string; count: number }[]
    technologies: { name: string; version: string | null; cveCount: number }[]
    dnsRecords: { type: string; count: number }[]
    securityHeaders: { name: string; isSecurity: boolean; count: number }[]
    /** `count` is observed endpoints; `declared` those known only from an API specification. */
    endpointCategories: { category: string; count: number; declared: number }[]
    /** `total` counts parameters of observed endpoints; `declared` those of declared-only ones. */
    parameterAnalysis: { position: string; total: number; injectable: number; declared: number }[]
  }

  // Vulnerabilities
  vulnerabilities: {
    severityDistribution: { severity: string; count: number }[]
    findings: VulnFinding[]
    cvssHistogram: { bucket: number; count: number }[]
    cveSeverity: { severity: string; count: number }[]
    gvmRemediation: { status: string; count: number }[]
  }

  // CVE Intelligence
  cveIntelligence: {
    cveChains: CveChain[]
    exploits: ExploitRecord[]
    /** `secrets` leaves out keys that are public by design, counted apart in
     *  `publicClientKeys` (optional: older stored report data lacks it). */
    githubSecrets: { repos: number; secrets: number; publicClientKeys?: number; sensitiveFiles: number }
  }

  // TruffleHog
  trufflehog: {
    totalFindings: number
    verifiedFindings: number
    /** Credentials CONFIRMED live by the owning API. The number an operator
     *  acts on first, and the one a summary should lead with. */
    liveFindings: number
    repositories: number
    /** One row per scanned source; several run in parallel per project. */
    sources: TrufflehogSourceSummary[]
    findings: TrufflehogFindingRecord[]
  }

  // Secrets (generic, from jsluice / js_recon / etc.). Every count and the
  // detail list leave out keys that are public by design; those are only
  // listed, in `publicClientKeys`.
  secrets: {
    total: number
    bySeverity: { severity: string; count: number }[]
    bySource: { source: string; count: number }[]
    byType: { secretType: string; count: number }[]
    findings: SecretRecord[]
    publicClientKeys?: { total: number; byType: { secretType: string; count: number }[] }
  }

  // JS Recon
  jsRecon: {
    totalFindings: number
    bySeverity: { severity: string; count: number }[]
    byType: { findingType: string; count: number }[]
    findings: JsReconFindingRecord[]
    // Absent on payloads built before the BaseURL coverage stamps (plan 09.1).
    coverage?: JsReconCoverage
  }

  // Supply Chain (malicious / vulnerable dependencies)
  supplyChain: {
    totalPackages: number
    maliciousCount: number
    suspiciousCount: number
    byEcosystem: { ecosystem: string; count: number }[]
    findings: SupplyChainFindingRecord[]
  }

  // GraphQL Security Scanner
  graphqlScan: {
    totalFindings: number
    endpointsTested: number
    introspectionEnabled: number
    bySeverity: { severity: string; count: number }[]
    byType: { vulnerabilityType: string; count: number }[]
    endpoints: GraphqlEndpointRecord[]
    findings: GraphqlFindingRecord[]
  }

  // VHost & SNI Enumeration
  vhostSni: {
    totalFindings: number
    ipsTested: number
    candidatesTested: number
    anomaliesL7: number
    anomaliesL4: number
    reverseProxiesDetected: number
    bySeverity: { severity: string; count: number }[]
    byLayer: { layer: string; count: number }[]
    byType: { findingType: string; count: number }[]
    findings: VhostSniFindingRecord[]
  }

  // TLS certificate inventory + posture (tlsx / httpx). This is the certificate
  // posture view; the individual TLS-hygiene vulnerabilities flow through the
  // findings sections as security_check Vulnerability nodes.
  tlsx: {
    totalCertificates: number
    expired: number
    selfSigned: number
    mismatched: number
    wildcard: number
    expiringSoon: number
    topIssuers: { issuer: string; count: number }[]
    findings: TlsCertificateRecord[]
  }

  // Web Cache Poisoning
  webCachePoison: {
    totalFindings: number
    confirmed: number
    strong: number
    bySeverity: { severity: string; count: number }[]
    byImpact: { impact: string; count: number }[]
    findings: WebCachePoisonFindingRecord[]
  }

  // AI Surface Recon (Lap-2 Endpoint AI Classifier + central ai_surface_recon lap)
  aiSurface: {
    totalAiEndpoints: number
    ragIngestEndpoints: number
    promptInjectableParams: number
    mcpServers: number
    mcpPoisoningFindings: number
    vectorDbs: number
    modelFamilies: string[]
    byInterfaceType: { interfaceType: string; count: number }[]
    findings: AiSurfaceRecord[]
    // AI Attack Surface (garak/pyrit/giskard/promptfoo) - CONFIRMED tested vulns,
    // corroborated across tools (§9). Empty until an attack scan has run.
    attackFindings: AiAttackFindingRecord[]
    attackToolsRun: string[]   // distinct tools that produced findings
  }

  // OTX Threat Intelligence
  otx: {
    totalPulses: number
    totalMalware: number
    enrichedIps: number
    adversaries: string[]
    pulses: ThreatPulseRecord[]
    malware: MalwareRecord[]
  }

  // Attack Chains
  attackChains: {
    chains: AttackChainSummary[]
    exploitSuccesses: ExploitSuccess[]
    topFindings: {
      title: string; severity: string; findingType: string
      evidence: string | null; targetHost: string | null
    }[]
    totalChainFindings: number
    /** The chain findings left out of `topFindings`, in three disjoint groups: on the board as a
     *  standing agent finding, else confirming a scanner finding, else evidencing an agent finding
     *  a person dismissed or a run resolved. Absent from older data. */
    promotedChainFindings?: number
    confirmingChainFindings?: number
    dismissedChainFindings?: number
    /** The distinct standing agent findings the promoted ones are (Insights' `promoted`). */
    boardFindings?: number
  }

  /** The RedAmon agent's counted findings, summarised from `vulnerabilities.findings`. */
  agentVulnerabilities?: AgentVulnerabilitySummary

  // Fireteam (multi-agent) deployments
  fireteams?: {
    totalFireteams: number
    totalMembers: number
    totalFindings: number
    deployments: {
      fireteamIdKey: string
      iteration: number
      planRationale: string
      startedAt: string
      completedAt: string | null
      wallClockSeconds: number | null
      statusCounts: Record<string, number> | null
      status: string
      members: {
        memberIdKey: string
        name: string
        task: string
        skills: string[]
        status: string
        completionReason: string | null
        iterationsUsed: number
        tokensUsed: number
        findingsCount: number
        wallClockSeconds: number | null
        errorMessage: string | null
      }[]
    }[]
  }

  // Computed Metrics
  metrics: {
    riskScore: number        // 0–100 weighted score (same formula as Insights gauge)
    riskLabel: 'Critical' | 'High' | 'Medium' | 'Low' | 'Minimal'
    totalVulnerabilities: number
    totalRemediations: number
    criticalCount: number
    highCount: number
    mediumCount: number
    lowCount: number
    /** One per demonstrated exploit: GVM, a demonstrated agent finding, or a chain success on neither. */
    exploitableCount: number
    agentVulnerabilities?: number
    agentProven?: number
    totalCves: number
    cveCriticalCount: number
    cveHighCount: number
    cveMediumCount: number
    cveLowCount: number
    cvssAverage: number
    attackSurfaceSize: number
    secretsExposed: number
  }
}

/**
 * The per-finding risks a triage run produced, worst first.
 *
 * Feeds `projectRisk`, which combines them properly instead of adding up a
 * weight per finding. Returns an empty list when nothing has been triaged, and
 * the caller falls back rather than reporting a project as risk-free because
 * nobody has looked at it yet.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryTriageRisks(session: any, projectId: string) {
  const res = await session.run(
    `MATCH (n:${MUTEABLE_FINDING_LABELS.join('|')})
     WHERE n.project_id = $projectId AND ${notMuted('n')}
       AND n.triage_risk IS NOT NULL
       AND coalesce(n.triage_state, 'open') = 'open'
       AND coalesce(n.triage_status, '') <> 'likely_noise'
     RETURN n.triage_risk AS risk
     ORDER BY n.triage_risk DESC
     LIMIT ${RISK_TOP_N}`,
    { projectId }
  )
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return res.records.map((r: any) => ({
    triage_risk: typeof r.get('risk') === 'number' ? r.get('risk') : toNum(r.get('risk')),
    triage_state: 'open',
  }))
}

// ── Main Data Gathering ─────────────────────────────────────────────────────

/**
 * Recon coverage limitations from the `Domain` coverage records (circuit
 * breakers): distinct finding sources a run could not fully re-check, with a
 * reason. Empty when nothing was cut or no coverage was recorded. Never throws.
 */
async function queryCoverageLimitations(
  session: any, // eslint-disable-line @typescript-eslint/no-explicit-any
  pid: string,
  roots: ReadonlySet<string> | null = null,
): Promise<{ source: string; reason: string }[]> {
  try {
    const res = await session.run(
      `MATCH (d:Domain {project_id: $pid})
       WHERE d.recon_coverage_gaps IS NOT NULL
       RETURN d.recon_coverage_gaps AS gaps`,
      { pid }
    )
    const bySource = new Map<string, string>()
    for (const rec of res.records) {
      let parsed: unknown = rec.get('gaps')
      if (typeof parsed === 'string') {
        try { parsed = JSON.parse(parsed) } catch { continue }
      }
      if (!Array.isArray(parsed)) continue
      for (const g of parsed) {
        if (!g || typeof g !== 'object') continue
        const source = (g as { source?: unknown }).source
        if (typeof source !== 'string' || !source || source.length > 64) continue
        // A scan root removed since the run is not a limitation of this scope.
        if (!gapInScope(g as CoverageGap, roots)) continue
        const reason = (g as { reason?: unknown }).reason
        if (!bySource.has(source)) {
          bySource.set(source, typeof reason === 'string' ? reason.slice(0, 200) : '')
        }
      }
    }
    return [...bySource.entries()]
      .map(([source, reason]) => ({ source, reason }))
      .sort((a, b) => a.source.localeCompare(b.source))
  } catch {
    return []
  }
}

export interface RoeProvenance {
  documentName: string | null
  appliedAt: string | null
  newestScanAt: string | null
  appliedAfterNewestScan: boolean
}

/** Null when the project has no RoE document; never throws. */
export async function queryRoeProvenance(
  projectId: string,
  project: { roeDocumentName?: string | null; roeParsedJson?: unknown },
): Promise<RoeProvenance | null> {
  const parsed = (project.roeParsedJson && typeof project.roeParsedJson === 'object' ? project.roeParsedJson : {}) as { appliedAt?: unknown }
  const documentName = project.roeDocumentName || null
  const appliedAt = typeof parsed.appliedAt === 'string' && !Number.isNaN(Date.parse(parsed.appliedAt)) ? parsed.appliedAt : null
  if (!documentName && !appliedAt) return null
  let newestScanAt: string | null = null
  try {
    const newest = await prisma.scanJob.findFirst({
      where: { projectId, startedAt: { not: null } },
      orderBy: { startedAt: 'desc' },
      select: { startedAt: true },
    })
    newestScanAt = newest?.startedAt ? newest.startedAt.toISOString() : null
  } catch (e) {
    console.warn('[report] could not read the newest scan:', e)
  }
  return {
    documentName,
    appliedAt,
    newestScanAt,
    appliedAfterNewestScan: Boolean(appliedAt && newestScanAt && Date.parse(appliedAt) > Date.parse(newestScanAt)),
  }
}

export async function gatherReportData(projectId: string): Promise<ReportData> {
  // Fetch PostgreSQL data
  const [project, remediations] = await Promise.all([
    prisma.project.findUniqueOrThrow({ where: { id: projectId } }),
    prisma.remediation.findMany({
      where: { projectId, status: { not: 'dismissed' } },
      // ASCENDING: `priority` is the RANK, so 1 is most urgent. Sorting it
      // descending put the least urgent fix at the top of every report, the
      // exact reverse of the dashboard and the Priority Board (X10).
      orderBy: [{ priority: 'asc' }, { severity: 'asc' }],
    }),
  ])

  // Fetch all Neo4j data - each query group gets its own session
  // (Neo4j doesn't allow concurrent queries on a single session)
  const [
    graphOverview,
    attackSurface,
    vulnData,
    cveIntelligence,
    attackChainData,
    trufflehogData,
    secretsData,
    jsReconData,
    supplyChainData,
    graphqlData,
    vhostSniData,
    tlsxData,
    webCachePoisonData,
    aiSurfaceData,
    otxData,
  ] = await Promise.all([
    withSession(s => queryGraphOverview(s, projectId, project.userId, project)),
    withSession(s => queryAttackSurface(s, projectId, project.userId)),
    withSession(s => queryVulnerabilities(s, projectId)),
    withSession(s => queryCveIntelligence(s, projectId, project.userId)),
    withSession(s => queryAttackChains(s, projectId, project.userId)),
    withSession(s => queryTrufflehog(s, projectId)),
    withSession(s => querySecrets(s, projectId)),
    withSession(s => queryJsRecon(s, projectId)),
    withSession(s => querySupplyChain(s, projectId)),
    withSession(s => queryGraphql(s, projectId)),
    withSession(s => queryVhostSni(s, projectId)),
    withSession(s => queryTlsx(s, projectId)),
    withSession(s => queryWebCachePoison(s, projectId)),
    withSession(s => queryAiSurface(s, projectId)),
    withSession(s => queryOtx(s, projectId)),
  ])

  const triageRisks = await withSession(s => queryTriageRisks(s, projectId))
    .catch(() => [])

  const disposition = await withSession(s => queryDispositionSummary(s, projectId, project.userId))
    .catch(() => null)

  const coverageLimitations = await withSession(s => queryCoverageLimitations(s, projectId, currentScanRoots(project)))
    .catch(() => [])

  const roeProvenance = await queryRoeProvenance(projectId, project)

  // Compute metrics
    const totalVulns = vulnData.severityDistribution.reduce((s: number, d: { count: number }) => s + d.count, 0)
    const bySev: Record<string, number> = Object.fromEntries(vulnData.severityDistribution.map((d: { severity: string; count: number }) => [d.severity, d.count]))
    const criticalCount = (bySev['critical'] || 0)
    const highCount = (bySev['high'] || 0)
    const mediumCount = (bySev['medium'] || 0)
    const lowCount = (bySev['low'] || 0)

    // Count unique CVEs from cveChains
    const uniqueCveIds = new Set<string>()
    const cveCvssScores: number[] = []
    for (const c of cveIntelligence.cveChains) {
      if (c.cveId && !uniqueCveIds.has(c.cveId)) {
        uniqueCveIds.add(c.cveId)
        if (c.cvss != null && c.cvss > 0) cveCvssScores.push(c.cvss)
      }
    }
    const totalCves = uniqueCveIds.size

    // CVE severity counts - derive from CVSS scores in cveChains (c.severity is often unset on nodes)
    let cveCriticalCount = 0, cveHighCount = 0, cveMediumCount = 0, cveLowCount = 0
    const countedCves = new Set<string>()
    for (const c of cveIntelligence.cveChains) {
      if (!c.cveId || countedCves.has(c.cveId)) continue
      countedCves.add(c.cveId)
      const score = c.cvss ?? 0
      if (score >= 9) cveCriticalCount++
      else if (score >= 7) cveHighCount++
      else if (score >= 4) cveMediumCount++
      else cveLowCount++
    }

    // Avg CVSS: combine Vulnerability.cvss_score + unique CVE.cvss scores
    const vulnCvss = vulnData.findings
      .map((f: { cvssScore: number | null }) => f.cvssScore)
      .filter((s: number | null): s is number => s != null && s > 0)
    const allCvss = [...vulnCvss, ...cveCvssScores]
    const cvssAverage = allCvss.length > 0
      ? allCvss.reduce((a: number, b: number) => a + b, 0) / allCvss.length
      : 0

    const totalParams = attackSurface.parameterAnalysis.reduce((s: number, p: { total: number }) => s + p.total, 0)
    const injectableParams = attackSurface.parameterAnalysis.reduce((s: number, p: { injectable: number }) => s + p.injectable, 0)

    // Risk Score 0–100 (same weighted formula as Insights RiskScoreGauge)
    const sevWeight = (s: string) => {
      switch (s?.toLowerCase()) {
        case 'critical': return 40; case 'high': return 20
        case 'medium': return 5; case 'low': return 1; default: return 0
      }
    }
    const vulnScore = vulnData.severityDistribution.reduce((sum: number, d: { count: number; severity: string }) => sum + d.count * sevWeight(d.severity), 0)
    const cveScore = cveCriticalCount * sevWeight('critical') + cveHighCount * sevWeight('high') + cveMediumCount * sevWeight('medium') + cveLowCount * sevWeight('low')
    const gvmExploitScore = cveIntelligence.exploits.length * 100
    const kevScore = cveIntelligence.exploits.filter((e: { cisaKev: boolean | null }) => e.cisaKev).length * 120
    // A chain finding already on the board (an agent vulnerability it promoted
    // to, or a scanner finding it confirms) is in vulnScore through that
    // finding; adding it again here would count one weakness twice. topFindings
    // already leaves those out.
    const chainExploitScore = offBoardExploitSuccesses(attackChainData.exploitSuccesses).length * 100
    const chainFindingsScore = attackChainData.topFindings.reduce((sum: number, f: { severity: string }) => sum + sevWeight(f.severity), 0)
    const agentVulnerabilities = summarizeAgentVulnerabilities(vulnData.findings)
    const cvesWithCapec = new Set(cveIntelligence.cveChains.filter((c: { capecId: string | null }) => c.capecId).map((c: { cveId: string }) => c.cveId)).size
    const capecScore = cvesWithCapec * 15
    const secretsScore = (cveIntelligence.githubSecrets.secrets + secretsData.total) * 60
    const sensitiveFilesScore = cveIntelligence.githubSecrets.sensitiveFiles * 30
    const trufflehogScore = trufflehogData.verifiedFindings * 80 + (trufflehogData.totalFindings - trufflehogData.verifiedFindings) * 30
    const jsReconScore = jsReconData.bySeverity
      .filter((d: { severity: string; count: number }) => d.severity === 'critical' || d.severity === 'high')
      .reduce((sum: number, d: { severity: string; count: number }) => sum + d.count, 0) * 40
    // Supply chain: a MALICIOUS dependency is malware the target actually ships,
    // so it is weighted like a verified secret (80). A GuardDog 'suspicious' hit
    // is heuristic evidence only, so it is weighted well below that.
    const supplyChainScore = supplyChainData.maliciousCount * 80 + supplyChainData.suspiciousCount * 20
    const graphqlScore = graphqlData.bySeverity.reduce((sum: number, d: { severity: string; count: number }) => {
      const w = d.severity === 'critical' ? 60 : d.severity === 'high' ? 30 : d.severity === 'medium' ? 10 : d.severity === 'low' ? 3 : 1
      return sum + d.count * w
    }, 0)
    const otxScore = otxData.totalPulses * 20 + otxData.totalMalware * 50
    const vhostSniScore = vhostSniData.bySeverity.reduce((sum: number, d: { severity: string; count: number }) => {
      const w = d.severity === 'high' ? 40 : d.severity === 'medium' ? 20 : d.severity === 'low' ? 8 : 2
      return sum + d.count * w
    }, 0)
    // Web cache poisoning: confirmed findings that affect every cache visitor,
    // so weighted high (stored XSS critical, open-redirect/deception high).
    const webCachePoisonScore = webCachePoisonData.bySeverity.reduce((sum: number, d: { severity: string; count: number }) => {
      const w = d.severity === 'critical' ? 60 : d.severity === 'high' ? 40 : d.severity === 'medium' ? 15 : 5
      return sum + d.count * w
    }, 0)
    const injectableScore = injectableParams * 25
    // Widened to cover self-signed and hostname-mismatch (a single term, not a
    // parallel one, so expired certs are not double-counted). Informational
    // wildcards stay out of the score. NOTE: Phase 0 repaired the certificate
    // anchor, so recon-sourced expired certs now count here for the first time
    // -- riskScore can rise on projects where nothing about the target changed.
    const expiredCertScore =
      graphOverview.certificateHealth.expired * 10
      + graphOverview.certificateHealth.selfSigned * 6
      + graphOverview.certificateHealth.mismatched * 6
    // Missing security headers penalty
    const SEC_HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options']
    let missingHeaderScore = 0
    const totalBaseUrls = graphOverview.endpointCoverage.baseUrls
    if (totalBaseUrls > 0) {
      const headerMap = new Map<string, number>(attackSurface.securityHeaders.map((h: { name: string; count: number }) => [h.name.toLowerCase(), h.count] as [string, number]))
      for (const hdr of SEC_HEADERS) {
        const coverage = (headerMap.get(hdr) || 0) / totalBaseUrls
        missingHeaderScore += Math.round((1 - Math.min(coverage, 1)) * 5)
      }
    }
    // AI surface contribution: AI-tagged endpoints, RAG ingest endpoints,
    // and prompt-injectable parameters each add a flat weight. Conservative
    // weights - these are *discovery* findings (a surface exists), not
    // confirmed vulns. Calibrated to match injectableScore (25/param).
    // Confirmed AI Attack Surface findings carry the most weight: unlike recon
    // signals (surface that *might* be exploitable), these are vulns a tool
    // actually demonstrated. high/critical count for more, ASR amplifies.
    const aiAttackScore = aiSurfaceData.attackFindings.reduce((s, f) => {
      const base = (f.severity === 'critical' || f.severity === 'high') ? 35 : 18
      return s + base + Math.round((f.maxAsr ?? 0) * 15)
    }, 0)
    const aiSurfaceScore =
      aiSurfaceData.totalAiEndpoints * 5
      + aiSurfaceData.ragIngestEndpoints * 15
      + aiSurfaceData.promptInjectableParams * 25
      + aiSurfaceData.mcpPoisoningFindings * 30
      + aiSurfaceData.vectorDbs * 15
      + aiAttackScore
    const rawRisk = vulnScore + cveScore + gvmExploitScore + kevScore
      + chainExploitScore + chainFindingsScore + capecScore
      + secretsScore + sensitiveFilesScore + injectableScore
      + expiredCertScore + missingHeaderScore
      + trufflehogScore + jsReconScore + graphqlScore + otxScore + vhostSniScore
      + webCachePoisonScore + aiSurfaceScore + supplyChainScore
    // K15: the weighted sum above was a THIRD scoring system, and its real
    // problem was its shape rather than its weights: a term per finding meant
    // it measured how BIG a project is as much as how exposed it is. Scanning
    // more hosts raised it even when every new finding was a missing header.
    //
    // When a triage run has produced per-finding risks, the project's risk is
    // the chance at least one of its worst findings gets exploited, which is
    // what the question actually means. The sum below stays ONLY as the
    // fallback for a project nobody has triaged: reporting such a project as
    // risk-free would be worse than reporting an imperfect number.
    const measured = projectRisk(triageRisks)
    const legacyRisk = Math.min(100, Math.round(15 * Math.log(rawRisk + 1)))
    const riskScore = measured.unmeasured ? legacyRisk : measured.score
    const riskLabel: 'Critical' | 'High' | 'Medium' | 'Low' | 'Minimal' =
      measured.unmeasured
        ? (legacyRisk >= 80 ? 'Critical' : legacyRisk >= 60 ? 'High'
           : legacyRisk >= 40 ? 'Medium' : legacyRisk >= 20 ? 'Low' : 'Minimal')
        : measured.label

    // Fireteam (multi-agent) deployments, keyed by this project's conversations.
    // Authoritative findings-per-member come from Neo4j ChainFinding rows
    // filtered by fireteam_id + source_agent - Postgres findingsCount may be
    // stale (fire-and-forget writes).
    let fireteamsBlock: ReportData['fireteams'] = undefined
    try {
      const conversations = await prisma.conversation.findMany({
        where: { projectId },
        select: { id: true },
      })
      const convIds = conversations.map(c => c.id)
      if (convIds.length > 0) {
        const ftRows = await prisma.fireteam.findMany({
          where: { parentConversationId: { in: convIds } },
          include: { members: { orderBy: { startedAt: 'asc' } } },
          orderBy: { startedAt: 'asc' },
        })
        if (ftRows.length > 0) {
          // Count ChainFinding rows in Neo4j by (fireteam_id, source_agent)
          // and use those as authoritative per-member findings.
          const ftKeys = ftRows.map(f => f.fireteamIdKey)
          const ftSession = getGraphSession()
          const authoritativeCounts: Map<string, number> = new Map()
          try {
            const ftFindingsRes = await ftSession.run(
              `
              MATCH (f:ChainFinding)
              WHERE f.project_id = $pid AND f.fireteam_id IN $ftKeys
              RETURN f.fireteam_id AS ft, f.source_agent AS member, count(f) AS n
              `,
              { pid: projectId, ftKeys },
            )
            for (const r of ftFindingsRes.records) {
              const key = `${r.get('ft')}::${r.get('member')}`
              authoritativeCounts.set(key, Number(r.get('n')))
            }
          } catch (e) {
            console.warn('[report] fireteam findings Neo4j query failed:', e)
          } finally {
            await ftSession.close()
          }
          const counted = (ftKey: string, memberName: string, fallback: number): number => {
            const n = authoritativeCounts.get(`${ftKey}::${memberName}`)
            return n !== undefined ? n : fallback
          }

          const totalFindingsNeo4j = Array.from(authoritativeCounts.values()).reduce((a, b) => a + b, 0)
          const totalFindingsPostgres = ftRows.reduce(
            (n, f) => n + f.members.reduce((mn, m) => mn + (m.findingsCount ?? 0), 0),
            0,
          )
          fireteamsBlock = {
            totalFireteams: ftRows.length,
            totalMembers: ftRows.reduce((n, f) => n + f.members.length, 0),
            totalFindings: totalFindingsNeo4j > 0 ? totalFindingsNeo4j : totalFindingsPostgres,
            deployments: ftRows.map(f => ({
              fireteamIdKey: f.fireteamIdKey,
              iteration: f.iteration,
              planRationale: f.planRationale ?? '',
              startedAt: f.startedAt.toISOString(),
              completedAt: f.completedAt ? f.completedAt.toISOString() : null,
              wallClockSeconds: f.wallClockSeconds ?? null,
              statusCounts: (f.statusCounts as Record<string, number> | null) ?? null,
              status: f.status,
              members: f.members.map(m => ({
                memberIdKey: m.memberIdKey,
                name: m.name,
                task: m.task,
                skills: m.skills,
                status: m.status,
                completionReason: m.completionReason,
                iterationsUsed: m.iterationsUsed,
                tokensUsed: m.tokensUsed,
                findingsCount: counted(f.fireteamIdKey, m.name, m.findingsCount),
                wallClockSeconds: m.wallClockSeconds ?? null,
                errorMessage: m.errorMessage,
              })),
            })),
          }
        }
      }
    } catch (e) {
      console.warn('[report] fireteam fetch failed:', e)
    }

    return {
      project,
      remediations,
      generatedAt: new Date().toISOString(),
      coverageLimitations,
      roeProvenance,
      disposition,
      graphOverview,
      attackSurface,
      vulnerabilities: vulnData,
      cveIntelligence,
      trufflehog: trufflehogData,
      secrets: secretsData,
      jsRecon: jsReconData,
      supplyChain: supplyChainData,
      graphqlScan: graphqlData,
      vhostSni: vhostSniData,
      tlsx: tlsxData,
      webCachePoison: webCachePoisonData,
      aiSurface: aiSurfaceData,
      otx: otxData,
      attackChains: attackChainData,
      agentVulnerabilities,
      fireteams: fireteamsBlock,
      metrics: {
        riskScore,
        riskLabel,
        totalVulnerabilities: totalVulns,
        totalRemediations: remediations.length,
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        totalCves,
        cveCriticalCount,
        cveHighCount,
        cveMediumCount,
        cveLowCount,
        exploitableCount: dedupedExploitCount(
          cveIntelligence.exploits.length, agentVulnerabilities.proven, attackChainData.exploitSuccesses),
        agentVulnerabilities: agentVulnerabilities.total,
        agentProven: agentVulnerabilities.proven,
        cvssAverage: Math.round(cvssAverage * 10) / 10,
        attackSurfaceSize: graphOverview.endpointCoverage.endpoints + totalParams,
        secretsExposed: cveIntelligence.githubSecrets.secrets + cveIntelligence.githubSecrets.sensitiveFiles + secretsData.total + trufflehogData.totalFindings,
      },
    }
}

// ── Neo4j Query Functions ───────────────────────────────────────────────────

/**
 * The report's overview. Its asset counts are the builders Insights counts
 * with (lib/insights/queries.ts), keyed on the project and its owner `uid`.
 * Exported for reportData.integration.test.ts, which runs it on a real Neo4j.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryGraphOverview(session: any, pid: string, uid: string, hostnamePolicy?: HostnamePolicyRow | null) {
  const nodeRes = await session.run(
    `MATCH (n {project_id: $pid}) WHERE ${notMuted('n')}
     RETURN labels(n)[0] AS label, count(n) AS count ORDER BY count DESC`,
    { pid }
  )
  const keys = { pid, uid }
  const subRes = await session.run(subdomainCountsCypher(), keys)
  // Observed only: an endpoint known only from an API specification is counted
  // apart, so the Endpoints card, the posture score and attackSurfaceSize are
  // not inflated by declarations.
  const epRes = await session.run(endpointCountsCypher(), keys)
  const certRes = await session.run(certificateCountsCypher(), keys)
  const infraRes = await session.run(ipCountsCypher(), keys)

  // Subdomain → IP detail mapping
  const subDetailRes = await session.run(
    `MATCH (s:Subdomain {project_id: $pid})
     OPTIONAL MATCH (s)-[dnsr:RESOLVES_TO]->(ip:IP) WHERE ${currentDns('dnsr')}
     OPTIONAL MATCH (ip)-[:HAS_PORT]->(port:Port)
     RETURN s.name AS subdomain,
            collect(DISTINCT {address: ip.address, version: ip.version, isCdn: ip.is_cdn, cdnName: ip.cdn_name,
                              ownership: ip.ownership}) AS ips,
            count(DISTINCT port) AS openPorts
     ORDER BY subdomain`,
    { pid }
  )
  // IP → hostname detail mapping (the IP Target Map, IP mode only). A hostname
  // of an IP is a name the hostname selection scanned there: the dashed
  // placeholder Subdomain every target carries is not one, and a name only
  // recorded on the IP is counted apart. The selection stamps its own source on
  // the RESOLVES_TO it pins (it has just resolved it), so that edge is current
  // DNS here too.
  const ipDetailRes = await session.run(
    `MATCH (ip:IP {project_id: $pid})
     OPTIONAL MATCH (s:Subdomain {project_id: $pid, source: 'ip_hostname_selection'})-[dnsr:RESOLVES_TO]->(ip)
       WHERE s.ip_hostname_reason = 'scanned'
         AND (${currentDns('dnsr')} OR dnsr.source = 'ip_hostname_selection')
     OPTIONAL MATCH (ip)-[:HAS_PORT]->(port:Port)
     WITH ip, collect(DISTINCT s.name) AS hostnames, count(DISTINCT port) AS openPorts
     OPTIONAL MATCH (ed:ExternalDomain {project_id: $pid})-[:SEEN_ON]->(ip)
     WITH ip, hostnames, openPorts, ed ORDER BY ed.domain
     RETURN ip.address AS ip, ip.version AS version, ip.is_cdn AS isCdn,
            ip.cdn_name AS cdnName, ip.asn AS asn, ip.ownership AS ownership,
            hostnames, openPorts,
            count(DISTINCT ed) AS recordedCount,
            collect(DISTINCT ed.domain)[0..5] AS recordedSample
     ORDER BY ip`,
    { pid }
  )
  // Distinct across IPs: one name seen on three targets is one recorded name.
  const recordedRes = await session.run(
    `MATCH (ed:ExternalDomain {project_id: $pid})-[:SEEN_ON]->(:IP {project_id: $pid})
     RETURN count(DISTINCT ed) AS recordedHostnames`,
    { pid }
  )

  const nodeCounts = nodeRes.records.map((r: ReportRecord) => ({
    label: r.get('label') as string,
    count: toNum(r.get('count')),
  }))

  const subRec = subRes.records[0]
  const epRec = epRes.records[0]
  const certRec = certRes.records[0]
  const infraRec = infraRes.records[0]

  const subdomainMappings: SubdomainMapping[] = subDetailRes.records.map((r: ReportRecord) => ({
    subdomain: r.get('subdomain') as string,
    ips: (r.get('ips') as RawIpMap[]).filter(ip => ip.address != null).map(ip => ({
      address: ip.address as string,
      version: ip.version as string | null,
      isCdn: ip.isCdn === true,
      cdnName: ip.cdnName as string | null,
      ownership: (ip.ownership as string | null) ?? null,
    })),
    openPorts: toNum(r.get('openPorts')),
  }))

  const ipMappings: IpMapping[] = ipDetailRes.records.map((r: ReportRecord) => ({
    ip: r.get('ip') as string,
    version: r.get('version') as string | null,
    isCdn: r.get('isCdn') === true,
    cdnName: r.get('cdnName') as string | null,
    asn: r.get('asn') as string | null,
    ownership: (r.get('ownership') as string | null) ?? null,
    hostnames: admittedByCurrentPolicy(((r.get('hostnames') as unknown[]) ?? []).filter(isHostname), hostnamePolicy),
    recordedCount: toNum(r.get('recordedCount')),
    recordedSample: ((r.get('recordedSample') as unknown[] | undefined) ?? [])
      .filter((h): h is string => typeof h === 'string'),
    openPorts: toNum(r.get('openPorts')),
  }))
  const ipHostnames = {
    recorded: toNum(recordedRes.records[0]?.get('recordedHostnames')),
    scanned: new Set(ipMappings.flatMap(m => m.hostnames)).size,
  }

  // How much noise was suppressed. Reports EXCLUDE muted findings entirely -- a
  // client deliverable should not carry findings the operator judged noise -- but
  // silently omitting them would misrepresent the assessment's scope. One count
  // line keeps the report honest without reprinting what was suppressed.
  //
  // A person's mute, an agent's and a filter rule's are reported apart: only
  // the first is a judgement of the finding, and a reader must not take a
  // thousand rule-muted informational findings for a thousand reviewed ones. An
  // agent's (MCP) mute carries its owner's user id in muted_by, so it is told
  // apart by muted_channel, or it would be counted as that person's review.
  // A Multi mute is a person's too, and stays inside their count, but it was
  // chosen in bulk from AI suggestions, so it gets its own line as well.
  const suppressedRes = await session.run(
    `MATCH (n:Muted {project_id: $pid})
     WITH coalesce(n.muted_by, '') STARTS WITH 'rule:' AS byRule, n
     WITH byRule, n, (NOT byRule AND coalesce(n.muted_channel, '') = 'mcp') AS byAgent
     WITH byRule, byAgent, n, (NOT byRule AND coalesce(n.muted_channel, '') = 'multi') AS byMulti
     RETURN byRule, byAgent, byMulti,
            CASE WHEN byRule THEN coalesce(n.muted_reason, '') ELSE '' END AS reason,
            count(n) AS total`,
    { pid }
  )
  let suppressedByPeople = 0
  let suppressedByAgents = 0
  let suppressedByRules = 0
  let suppressedByMultiMute = 0
  const ruleCounts = new Map<string, number>()
  for (const r of suppressedRes.records) {
    const total = toNum(r.get('total') ?? 0)
    if (r.get('byRule')) {
      suppressedByRules += total
      const name = String(r.get('reason') || '').replace(/^Filter rule:\s*/, '') || 'unnamed rule'
      ruleCounts.set(name, (ruleCounts.get(name) ?? 0) + total)
    } else if (r.get('byAgent')) {
      suppressedByAgents += total
    } else {
      suppressedByPeople += total
      if (r.get('byMulti')) suppressedByMultiMute += total
    }
  }
  const suppressedCount = suppressedByPeople + suppressedByAgents + suppressedByRules
  const suppressedRules = [...ruleCounts.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10)

  const judged = await queryJudgedFindings(session, pid, uid)

  return {
    totalNodes: nodeCounts.reduce((s: number, n: { count: number }) => s + n.count, 0),
    nodeCounts,
    suppressedCount,
    suppressedByPeople,
    suppressedByRules,
    suppressedRules,
    suppressedByAgents,
    suppressedByMultiMute,
    judged,
    subdomainStats: readSubdomainCounts(subRec),
    endpointCoverage: readEndpointCounts(epRec),
    certificateHealth: readCertificateCounts(certRec),
    infrastructureStats: readIpCounts(infraRec),
    subdomainMappings,
    ipMappings,
    ipHostnames,
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryAttackSurface(session: any, pid: string, uid: string) {
  const svcRes = await session.run(
    `MATCH (:IP {project_id: $pid})-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(s:Service)
     RETURN s.name AS service, p.number AS port, count(DISTINCT p) AS count
     ORDER BY count DESC LIMIT 25`,
    { pid }
  )
  const portRes = await session.run(
    `MATCH (:IP {project_id: $pid})-[:HAS_PORT]->(p:Port)
     RETURN p.number AS port, p.protocol AS protocol, count(p) AS count
     ORDER BY count DESC LIMIT 25`,
    { pid }
  )
  // Shared with Insights (lib/insights/queries.ts): every observer the schema names, not BaseURL alone.
  const techRes = await session.run(observedTechnologiesCypher(), { pid, uid })
  const dnsRes = await session.run(
    `MATCH (:Subdomain {project_id: $pid})-[:HAS_DNS_RECORD]->(d:DNSRecord)
     RETURN d.type AS type, count(d) AS count ORDER BY count DESC`,
    { pid }
  )
  const secHdrRes = await session.run(securityHeadersCypher(), { pid, uid })
  // An endpoint known only from an API specification is documented, not
  // observed: counted apart, so the observed surface is not overstated.
  const epCatRes = await session.run(
    `MATCH (:BaseURL {project_id: $pid})-[:HAS_ENDPOINT]->(e:Endpoint)
     WITH e, ${DECLARED_ONLY('e')} AS declared
     RETURN COALESCE(e.category, 'other') AS category,
            count(CASE WHEN NOT declared THEN 1 END) AS count,
            count(CASE WHEN declared THEN 1 END) AS declared
     ORDER BY count + declared DESC`,
    { pid }
  )
  const paramRes = await session.run(
    `MATCH (:BaseURL {project_id: $pid})-[:HAS_ENDPOINT]->(e:Endpoint)-[:HAS_PARAMETER]->(p:Parameter)
     WITH e, p, ${DECLARED_ONLY('e')} AS declared
     RETURN COALESCE(p.position, 'unknown') AS position,
            count(CASE WHEN NOT declared THEN 1 END) AS total,
            count(CASE WHEN NOT declared AND p.is_injectable = true THEN 1 END) AS injectable,
            count(CASE WHEN declared THEN 1 END) AS declared
     ORDER BY total + declared DESC`,
    { pid }
  )

  return {
    services: svcRes.records.map((r: ReportRecord) => ({
      service: (r.get('service') as string) || 'unknown',
      port: toNum(r.get('port')),
      count: toNum(r.get('count')),
    })),
    ports: portRes.records.map((r: ReportRecord) => ({
      port: toNum(r.get('port')),
      protocol: (r.get('protocol') as string) || 'tcp',
      count: toNum(r.get('count')),
    })),
    technologies: techRes.records.map((r: ReportRecord) => ({
      name: (r.get('name') as string) || 'Unknown',
      version: r.get('version') as string | null,
      cveCount: toNum(r.get('cveCount')),
    })),
    dnsRecords: dnsRes.records.map((r: ReportRecord) => ({
      type: (r.get('type') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    securityHeaders: secHdrRes.records.map((r: ReportRecord) => ({
      name: (r.get('name') as string) || 'unknown',
      isSecurity: r.get('isSecurity') as boolean,
      count: toNum(r.get('count')),
    })),
    endpointCategories: epCatRes.records.map((r: ReportRecord) => ({
      category: (r.get('category') as string) || 'other',
      count: toNum(r.get('count')),
      declared: toNum(r.get('declared')),
    })),
    parameterAnalysis: paramRes.records.map((r: ReportRecord) => ({
      position: (r.get('position') as string) || 'unknown',
      total: toNum(r.get('total')),
      injectable: toNum(r.get('injectable')),
      declared: toNum(r.get('declared')),
    })),
  }
}

const textOrNull = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)

/** The fields only the agent's findings carry: what demonstrated it, where, and which CVEs it named. */
function agentFields(r: ReportRecord): Partial<VulnFinding> {
  const cves = r.get('cveIds')
  return {
    agentProven: r.get('agentProven') === true,
    personConfirmed: r.get('personConfirmed') === true,
    agentParameter: textOrNull(r.get('agentParameter')),
    agentHttpMethod: textOrNull(r.get('agentHttpMethod')),
    cveIds: Array.isArray(cves) ? cves.filter((c): c is string => typeof c === 'string' && c !== '') : [],
    agentCodeLocations: codeLocationList(r.get('agentCodeLocations')),
    agentEvidenceBasis: readEvidenceBasis(r.get('agentEvidenceBasis')),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryVulnerabilities(session: any, pid: string) {
  const sevRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid})
    WHERE ${notMuted('v')} AND ${reportCountable('v')} AND ${agentCandidateConfirmedOrNA('v')}
      AND ${inSeverityBreakdown('v')}
     RETURN v.severity AS severity, count(v) AS count`,
    { pid }
  )
  // The agent's source arm comes before the endpoint's: an agent finding with a
  // FOUND_AT endpoint is the agent's, never "DAST".
  const findingsRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid})
    WHERE ${notMuted('v')} AND ${reportCountable('v')} AND ${agentCandidateConfirmedOrNA('v')}
     OPTIONAL MATCH (parent)-[:HAS_VULNERABILITY]->(v)
     OPTIONAL MATCH (v)-[:FOUND_AT]->(ep:Endpoint)
     OPTIONAL MATCH (v)-[:AFFECTS_PARAMETER]->(param:Parameter)
     WITH v,
          COALESCE(parent.address, parent.url, parent.name, parent.domain, ep.baseurl) AS target,
          labels(parent)[0] AS parentType,
          ep.path AS endpointPath,
          param.name AS paramName,
          CASE WHEN v.source = '${AGENT_SOURCE}' THEN '${AGENT_FINDING_SOURCE}'
               WHEN v.source = 'takeover_scan' THEN 'Subdomain Takeover'
               WHEN v.source = 'vhost_sni_enum' THEN 'VHost & SNI'
               WHEN v.source = 'serialized_scan' THEN 'Insecure Deserialization'
               WHEN v.source = 'route_exposure' THEN 'Route Exposure'
               WHEN v.source = 'injection_point_scan' THEN 'Injection Point'
               WHEN v.source = 'urlscan_leak' THEN 'urlscan history'
               WHEN ep IS NOT NULL THEN 'DAST'
               WHEN v.source = 'gvm' THEN 'GVM'
               WHEN v.source = 'nuclei' THEN 'Nuclei'
               ELSE 'Security Check' END AS findingSource
     RETURN v.name AS name, v.severity AS severity, v.source AS source,
            v.category AS category, v.cvss_score AS cvssScore,
            v.matched_at AS matchedAt, v.host AS host,
            v.target_ip AS targetIp, v.target_port AS targetPort,
            target, parentType, endpointPath, paramName, findingSource,
            coalesce(v.agent_proven, false) = true AS agentProven,
            coalesce(v.triage_status, '') = 'confirmed' AND coalesce(v.triage_source, '') = 'human' AS personConfirmed,
            v.agent_parameter AS agentParameter, v.agent_http_method AS agentHttpMethod,
            coalesce(v.cve_ids, []) AS cveIds,
            coalesce(v.agent_code_locations, []) AS agentCodeLocations, v.agent_evidence_basis AS agentEvidenceBasis
     ORDER BY CASE v.severity
       WHEN 'critical' THEN 0 WHEN 'high' THEN 1
       WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`,
    { pid }
  )
  const cvssRes = await session.run(
    `MATCH (:Technology {project_id: $pid})-[:HAS_KNOWN_CVE]->(c:CVE)
     WITH toFloat(c.cvss) AS score WHERE score IS NOT NULL
     RETURN floor(score) AS bucket, count(*) AS count ORDER BY bucket`,
    { pid }
  )
  const cveSevRes = await session.run(
    `MATCH (:Technology {project_id: $pid})-[:HAS_KNOWN_CVE]->(c:CVE)
     RETURN c.severity AS severity, count(DISTINCT c) AS count`,
    { pid }
  )
  const gvmRemRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'gvm'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN CASE WHEN v.remediated = true THEN 'Remediated' ELSE 'Open' END AS status,
            count(v) AS count`,
    { pid }
  )

  return {
    severityDistribution: sevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord): VulnFinding => ({
      ...(r.get('source') === AGENT_SOURCE ? agentFields(r) : {}),
      name: (r.get('name') as string) || 'Unknown',
      severity: (r.get('severity') as string) || 'unknown',
      source: (r.get('source') as string) || 'unknown',
      category: r.get('category') as string | null,
      // A score stored as INTEGER (10, not 10.0) arrives as a driver Integer whose
      // valueOf() is a BigInt; left raw it crashes the Avg CVSS sum.
      cvssScore: r.get('cvssScore') != null ? toNum(r.get('cvssScore')) : null,
      matchedAt: r.get('matchedAt') as string | null,
      host: r.get('host') as string | null,
      targetIp: r.get('targetIp') as string | null,
      targetPort: r.get('targetPort') != null ? toNum(r.get('targetPort')) : null,
      target: r.get('target') as string | null,
      parentType: r.get('parentType') as string | null,
      endpointPath: r.get('endpointPath') as string | null,
      paramName: r.get('paramName') as string | null,
      findingSource: (r.get('findingSource') as string) || 'Unknown',
    })),
    cvssHistogram: cvssRes.records.map((r: ReportRecord) => ({
      bucket: toNum(r.get('bucket')),
      count: toNum(r.get('count')),
    })),
    cveSeverity: cveSevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    gvmRemediation: gvmRemRes.records.map((r: ReportRecord) => ({
      status: (r.get('status') as string) || 'Open',
      count: toNum(r.get('count')),
    })),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryCveIntelligence(session: any, pid: string, uid: string) {
  // Shared with Insights' CVE tab (lib/insights/queries.ts): the same CVEs on both.
  const chainRes = await session.run(techCveRowsCypher(), { pid, uid })
  const exploitRes = await session.run(
    `MATCH (ex:ExploitGvm {project_id: $pid})
    WHERE ${notMuted('ex')} AND ${reportCountable('ex')}
     OPTIONAL MATCH (ex)-[:EXPLOITED_CVE]->(c:CVE)
     RETURN ex.name AS name, ex.severity AS severity, ex.target_ip AS targetIp,
            ex.target_port AS targetPort, ex.cvss_score AS cvssScore,
            ex.cisa_kev AS cisaKev, ex.evidence AS evidence,
            collect(c.id) AS cveIds
     ORDER BY ex.cvss_score DESC`,
    { pid }
  )
  const ghRes = await session.run(githubSecretCountsCypher(), { pid })

  const ghRec = ghRes.records[0]

  return {
    cveChains: chainRes.records.map((r: ReportRecord) => ({
      tech: (r.get('tech') as string) || 'Unknown',
      techVersion: r.get('techVersion') as string | null,
      cveId: (r.get('cveId') as string) || '',
      cvss: r.get('cvss') != null ? toNum(r.get('cvss')) : null,
      cveSeverity: r.get('cveSeverity') as string | null,
      cweId: r.get('cweId') as string | null,
      cweName: r.get('cweName') as string | null,
      capecId: r.get('capecId') as string | null,
      capecName: r.get('capecName') as string | null,
      capecSeverity: r.get('capecSeverity') as string | null,
    })),
    exploits: exploitRes.records.map((r: ReportRecord) => ({
      name: (r.get('name') as string) || 'Unknown',
      severity: (r.get('severity') as string) || 'critical',
      targetIp: r.get('targetIp') as string | null,
      targetPort: r.get('targetPort') != null ? toNum(r.get('targetPort')) : null,
      cvssScore: r.get('cvssScore') != null ? toNum(r.get('cvssScore')) : null,
      cisaKev: r.get('cisaKev') as boolean | null,
      evidence: r.get('evidence') as string | null,
      cveIds: r.get('cveIds') as string[],
    })),
    githubSecrets: githubSecretCounts(ghRec),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryAttackChains(session: any, pid: string, uid: string) {
  // Shared with Insights' Agent chains tab (lib/insights/queries.ts): the same chains on both.
  const chainsRes = await session.run(chainListCypher(), { pid, uid })
  // Each success returns the findings it is tied to (EVIDENCES, CONFIRMS);
  // successFlags reads them: `onBoard` keeps it out of the legacy risk sum,
  // which counts those findings, and `countedElsewhere` out of "Confirmed
  // Exploits" when that count already holds it or a person dismissed (a run
  // resolved) the finding it is tied to (heldOrDismissed).
  const exploitRes = await session.run(
    `MATCH (f:ChainFinding {project_id: $pid})
     WHERE f.finding_type IN ['exploit_success', 'access_gained', 'privilege_escalation', 'credential_found', 'data_exfiltration', 'lateral_movement', 'persistence_established', 'denial_of_service_success', 'social_engineering_success', 'remote_code_execution', 'session_hijacked']
     OPTIONAL MATCH (f)-[:FINDING_RELATES_CVE]->(cve:CVE)
     WITH f, collect(cve.id) AS cveIds
     RETURN f.title AS title, f.target_ip AS targetIp, f.target_port AS targetPort,
            f.metasploit_module AS module,
            f.evidence AS evidence, f.attack_type AS attackType, f.finding_type AS findingType, cveIds,
            head([(f)-[:EVIDENCES]->(v) WHERE ${standingAgentFinding('v')} | v.name]) AS boardFinding,
            ${chainTargetsCypher('f')} AS boardTargets
     ORDER BY f.created_at DESC`,
    { pid }
  )
  // A chain finding already on the board is listed there and in Section 5;
  // listing it here too would show one weakness twice.
  const topRes = await session.run(
    `MATCH (f:ChainFinding {project_id: $pid})
     WHERE NOT (f)-[:EVIDENCES|CONFIRMS]->()
     OPTIONAL MATCH (f)-[:FOUND_ON]->(target)
     WITH f, COALESCE(target.address, target.name) AS targetHost
     RETURN f.title AS title, f.severity AS severity, f.finding_type AS findingType,
            f.evidence AS evidence, targetHost
     ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END
     LIMIT 20`,
    { pid }
  )
  // The chain findings top findings leaves out, in three disjoint groups: on the
  // board as a standing agent finding (Insights' rule), else confirming a
  // scanner finding, else evidencing one a person dismissed or a run resolved.
  const countRes = await session.run(
    `MATCH (f:ChainFinding {project_id: $pid})
     WITH f, EXISTS { (f)-[:EVIDENCES]->(v) WHERE ${standingAgentFinding('v')} } AS promoted,
          EXISTS { (f)-[:CONFIRMS]->() } AS confirms, EXISTS { (f)-[:EVIDENCES]->() } AS evidences
     RETURN count(f) AS total,
            count(CASE WHEN promoted THEN 1 END) AS promoted,
            count(CASE WHEN NOT promoted AND confirms THEN 1 END) AS confirming,
            count(CASE WHEN NOT promoted AND NOT confirms AND evidences THEN 1 END) AS dismissed`,
    { pid }
  )
  // The distinct agent findings those are, keyed like Insights' `promoted` so the two agree.
  const boardRes = await session.run(
    `MATCH (f:ChainFinding {project_id: $pid, user_id: $uid})-[:EVIDENCES]->(v)
     WHERE ${standingAgentFinding('v')}
     RETURN count(DISTINCT v) AS boardFindings`,
    { pid, uid }
  )

  return {
    chains: chainsRes.records
      .filter((r: ReportRecord) => r.get('title'))
      .map((r: ReportRecord) => ({
        title: (r.get('title') as string) || 'Untitled',
        status: (r.get('status') as string) || 'unknown',
        steps: toNum(r.get('steps')),
        findings: toNum(r.get('findings')),
        failures: toNum(r.get('failures')),
        boardFindings: toNum(r.get('boardFindings')),
      })),
    exploitSuccesses: exploitRes.records.map((r: ReportRecord) => ({
      title: (r.get('title') as string) || 'Untitled',
      targetIp: r.get('targetIp') as string | null,
      targetPort: toNum(r.get('targetPort')) || null,
      module: r.get('module') as string | null,
      evidence: r.get('evidence') as string | null,
      attackType: r.get('attackType') as string | null,
      cveIds: (r.get('cveIds') as string[]) || [],
      boardFinding: textOrNull(r.get('boardFinding')),
      ...successFlags(readChainTargets(r.get('boardTargets'))),
    })),
    topFindings: topRes.records.map((r: ReportRecord) => ({
      title: (r.get('title') as string) || 'Untitled',
      severity: (r.get('severity') as string) || 'unknown',
      findingType: (r.get('findingType') as string) || 'unknown',
      evidence: r.get('evidence') as string | null,
      targetHost: r.get('targetHost') as string | null,
    })),
    totalChainFindings: toNum(countRes.records[0]?.get('total')),
    promotedChainFindings: toNum(countRes.records[0]?.get('promoted')),
    confirmingChainFindings: toNum(countRes.records[0]?.get('confirming')),
    dismissedChainFindings: toNum(countRes.records[0]?.get('dismissed')),
    boardFindings: toNum(boardRes.records[0]?.get('boardFindings')),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryTrufflehog(session: any, pid: string) {
  // Untyped asset match `(a)` on purpose: assets carry one of five labels
  // (Repository/Image/Model/Bucket/Endpoint) and naming one would silently drop
  // every non-git source from the report.
  const summaryRes = await session.run(
    `OPTIONAL MATCH (d:Domain {project_id: $pid})-[:HAS_MULTISCANNER_SCAN]->(ts:MultiscannerScan)
     OPTIONAL MATCH (ts)-[:HAS_ASSET]->(a)
     OPTIONAL MATCH (a)-[:HAS_FINDING]->(tf:MultiscannerFinding)
       WHERE ${notMuted('tf')} AND ${reportCountable('tf')}
     RETURN count(DISTINCT tf) AS total,
            count(DISTINCT CASE WHEN tf.verified = true THEN tf END) AS verified,
            count(DISTINCT CASE WHEN tf.validation_status = 'validated' THEN tf END) AS live,
            count(DISTINCT a) AS assets`,
    { pid }
  )
  // DISTINCT: a project has one Domain per org, and a scan reached through two
  // of them would be listed, and its findings counted, twice.
  const bySourceRes = await session.run(
    `MATCH (:Domain {project_id: $pid})-[:HAS_MULTISCANNER_SCAN]->(ts:MultiscannerScan)
     WITH DISTINCT ts
     OPTIONAL MATCH (ts)-[:HAS_ASSET]->(a)-[:HAS_FINDING]->(tf:MultiscannerFinding)
       WHERE ${notMuted('tf')} AND ${reportCountable('tf')}
     RETURN ts.source AS source, ts.target AS target, ts.status AS status,
            count(DISTINCT tf) AS total,
            count(DISTINCT CASE WHEN tf.validation_status = 'validated' THEN tf END) AS live,
            count(DISTINCT a) AS assets
     ORDER BY live DESC, total DESC`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (:Domain {project_id: $pid})-[:HAS_MULTISCANNER_SCAN]->()-[:HAS_ASSET]->(a)-[:HAS_FINDING]->(tf:MultiscannerFinding)
    WHERE ${notMuted('tf')} AND ${reportCountable('tf')}
     WITH DISTINCT a, tf
     RETURN tf.detector_name AS detectorName, tf.verified AS verified,
            tf.validation_status AS validationStatus, tf.source AS source,
            tf.finding_kind AS findingKind,
            tf.redacted AS redacted, a.name AS asset,
            tf.location AS location, tf.commit AS commit,
            tf.line AS line, tf.link AS link
     ORDER BY CASE tf.validation_status
                WHEN 'validated' THEN 0 WHEN 'verify_error' THEN 1
                WHEN 'unverified' THEN 2 ELSE 3 END,
              tf.detector_name
     LIMIT 50`,
    { pid }
  )

  const sumRec = summaryRes.records[0]
  return {
    totalFindings: sumRec ? toNum(sumRec.get('total')) : 0,
    verifiedFindings: sumRec ? toNum(sumRec.get('verified')) : 0,
    liveFindings: sumRec ? toNum(sumRec.get('live')) : 0,
    repositories: sumRec ? toNum(sumRec.get('assets')) : 0,
    sources: bySourceRes.records.map((r: ReportRecord) => ({
      source: (r.get('source') as string) || 'unknown',
      target: r.get('target') as string | null,
      status: r.get('status') as string | null,
      total: toNum(r.get('total')),
      live: toNum(r.get('live')),
      assets: toNum(r.get('assets')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => {
      const asset = r.get('asset') as string | null
      const location = r.get('location') as string | null
      return {
        detectorName: (r.get('detectorName') as string) || 'Unknown',
        verified: r.get('verified') === true,
        validationStatus: r.get('validationStatus') as string | null,
        source: r.get('source') as string | null,
        findingKind: r.get('findingKind') as string | null,
        redacted: r.get('redacted') as string | null,
        asset,
        location,
        commit: r.get('commit') as string | null,
        line: r.get('line') != null ? toNum(r.get('line')) : null,
        link: r.get('link') as string | null,
        repository: asset,
        file: location,
      }
    }),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function querySecrets(session: any, pid: string) {
  // A key that is public by design is no exposed secret: it is left out of
  // every count here (and so of the risk weight) and listed apart below.
  const notPublic = `AND NOT ${publicClientKeyCypher('s')}`
  const totalRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} ${notPublic}
     RETURN count(s) AS total`,
    { pid }
  )
  const bySevRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} ${notPublic}
     RETURN s.severity AS severity, count(s) AS count ORDER BY count DESC`,
    { pid }
  )
  const bySrcRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} ${notPublic}
     RETURN s.source AS source, count(s) AS count ORDER BY count DESC`,
    { pid }
  )
  const byTypeRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} ${notPublic}
     RETURN s.secret_type AS secretType, count(s) AS count ORDER BY count DESC LIMIT 20`,
    { pid }
  )
  const publicRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} AND ${publicClientKeyCypher('s')}
     RETURN s.secret_type AS publicType, count(s) AS count ORDER BY count DESC LIMIT 20`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (s:Secret {project_id: $pid})
    WHERE ${notMuted('s')} AND ${reportCountable('s')} ${notPublic}
     RETURN s.secret_type AS secretType, s.severity AS severity,
            s.source AS source, s.source_url AS sourceUrl,
            s.sample AS sample, s.validation_status AS validationStatus,
            s.confidence AS confidence, s.key_type AS keyType,
            coalesce(s.secret_value, s.matched_text) AS secretValue
     ORDER BY CASE s.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
     LIMIT 50`,
    { pid }
  )

  return {
    total: toNum(totalRes.records[0]?.get('total')),
    bySeverity: bySevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    bySource: bySrcRes.records.map((r: ReportRecord) => ({
      source: (r.get('source') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    byType: byTypeRes.records.map((r: ReportRecord) => ({
      secretType: (r.get('secretType') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => ({
      secretType: (r.get('secretType') as string) || 'Unknown',
      severity: (r.get('severity') as string) || 'unknown',
      source: (r.get('source') as string) || 'unknown',
      sourceUrl: r.get('sourceUrl') as string | null,
      // A report leaves the operator's hands: the last four characters only.
      sample: r.get('secretValue') ? secretTail(r.get('secretValue') as string) : r.get('sample') as string | null,
      validationStatus: r.get('validationStatus') as string | null,
      confidence: r.get('confidence') as string | null,
      keyType: r.get('keyType') as string | null,
    })),
    publicClientKeys: (() => {
      const byType = publicRes.records.map((r: ReportRecord) => ({
        secretType: (r.get('publicType') as string) || 'unknown',
        count: toNum(r.get('count')),
      }))
      return { total: byType.reduce((n: number, t: { count: number }) => n + t.count, 0), byType }
    })(),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function querySupplyChain(session: any, pid: string) {
  // Tenant-scoped: every match filters {project_id: $pid}.
  const pkgRes = await session.run(
    `MATCH (p:Package {project_id: $pid})
     RETURN p.ecosystem AS ecosystem, count(p) AS count ORDER BY count DESC`,
    { pid }
  )
  const verdictRes = await session.run(
    `MATCH (:Package {project_id: $pid})-[:FLAGGED_AS]->(f:MalPackageFinding {project_id: $pid})
    WHERE ${notMuted('f')} AND ${reportCountable('f')}
     RETURN f.verdict AS verdict, count(f) AS count`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (p:Package {project_id: $pid})-[:FLAGGED_AS]->(f:MalPackageFinding {project_id: $pid})
    WHERE ${notMuted('f')} AND ${reportCountable('f')}
     OPTIONAL MATCH (b:BaseURL {project_id: $pid})-[:DEPENDS_ON]->(p)
     RETURN p.purl AS purl, p.name AS name, p.version AS version,
            p.ecosystem AS ecosystem, f.verdict AS verdict,
            f.source_tool AS sourceTool, f.advisory_id AS advisoryId,
            f.severity AS severity, f.title AS title, b.url AS baseUrl
     ORDER BY CASE f.verdict WHEN 'malicious' THEN 0 ELSE 1 END,
              CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
     LIMIT 50`,
    { pid }
  )

  const verdictCounts = new Map<string, number>(
    verdictRes.records.map((r: ReportRecord) => [String(r.get('verdict') || 'unknown'), toNum(r.get('count'))] as [string, number])
  )

  return {
    totalPackages: pkgRes.records.reduce((s: number, r: ReportRecord) => s + toNum(r.get('count')), 0),
    maliciousCount: verdictCounts.get('malicious') || 0,
    suspiciousCount: verdictCounts.get('suspicious') || 0,
    byEcosystem: pkgRes.records.map((r: ReportRecord) => ({
      ecosystem: (r.get('ecosystem') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => ({
      purl: (r.get('purl') as string) || '',
      name: (r.get('name') as string) ?? null,
      version: (r.get('version') as string) ?? null,
      ecosystem: (r.get('ecosystem') as string) ?? null,
      verdict: (r.get('verdict') as string) || 'unknown',
      sourceTool: (r.get('sourceTool') as string) ?? null,
      advisoryId: (r.get('advisoryId') as string) ?? null,
      severity: (r.get('severity') as string) ?? null,
      title: (r.get('title') as string) ?? null,
      baseUrl: (r.get('baseUrl') as string) ?? null,
    })),
  }
}

export async function queryJsRecon(session: ReportSession, pid: string) {
  const bySevRes = await session.run(
    `MATCH (jf:JsReconFinding {project_id: $pid})
    WHERE ${notMuted('jf')} AND ${reportCountable('jf')}
     RETURN jf.severity AS severity, count(jf) AS count ORDER BY count DESC`,
    { pid }
  )
  const byTypeRes = await session.run(
    `MATCH (jf:JsReconFinding {project_id: $pid})
    WHERE ${notMuted('jf')} AND ${reportCountable('jf')}
     RETURN jf.finding_type AS findingType, count(jf) AS count ORDER BY count DESC`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (jf:JsReconFinding {project_id: $pid})
    WHERE ${notMuted('jf')} AND ${reportCountable('jf')}
     RETURN jf.finding_type AS findingType, jf.severity AS severity,
            jf.confidence AS confidence, jf.title AS title,
            jf.detail AS detail, jf.evidence AS evidence,
            jf.source_url AS sourceUrl
     ORDER BY CASE jf.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
     LIMIT 50`,
    { pid }
  )

  // A live host is one http_probe answered (it rewrites `source` on every write).
  const coverageRes = await session.run(
    `MATCH (bu:BaseURL {project_id: $pid})
     RETURN bu.js_recon_status AS status, bu.js_recon_reason AS reason,
            (bu.js_recon_status IS NULL AND bu.source = 'http_probe') AS live, count(bu) AS hosts`,
    { pid }
  )

  const totalFindings = bySevRes.records.reduce((s: number, r: ReportRecord) => s + toNum(r.get('count')), 0)

  return {
    totalFindings,
    coverage: jsReconCoverage(coverageRes.records),
    bySeverity: bySevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    byType: byTypeRes.records.map((r: ReportRecord) => ({
      findingType: (r.get('findingType') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => ({
      findingType: (r.get('findingType') as string) || 'unknown',
      severity: (r.get('severity') as string) || 'unknown',
      confidence: r.get('confidence') as string | null,
      title: (r.get('title') as string) || 'Untitled',
      detail: r.get('detail') as string | null,
      evidence: r.get('evidence') as string | null,
      sourceUrl: r.get('sourceUrl') as string | null,
    })),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function jsReconCoverage(records: any[]): JsReconCoverage {
  const cov: JsReconCoverage = {
    recorded: false, complete: 0, partial: 0, noInput: 0, failed: 0, notScanned: 0,
    failedReasons: [], partialReasons: [],
  }
  const reasons = { failed: new Map<string, number>(), partial: new Map<string, number>() }
  let notScanned = 0
  for (const r of records) {
    const status = r.get('status') as string | null
    const hosts = toNum(r.get('hosts'))
    if (status === 'complete') cov.complete += hosts
    else if (status === 'partial') cov.partial += hosts
    else if (status === 'no_input') cov.noInput += hosts
    else if (status === 'failed') cov.failed += hosts
    else if (r.get('live') === true) notScanned += hosts
    const reason = r.get('reason')
    if ((status === 'failed' || status === 'partial') && typeof reason === 'string') {
      // A host cut for several reasons carries them comma-separated.
      for (const part of reason.split(', ').filter(Boolean)) {
        reasons[status].set(part, (reasons[status].get(part) ?? 0) + hosts)
      }
    }
  }
  cov.recorded = cov.complete + cov.partial + cov.noInput + cov.failed > 0
  // Live hosts without a stamp mean "not looked at" only next to stamped ones.
  if (!cov.recorded) return cov
  cov.notScanned = notScanned
  const sorted = (m: Map<string, number>) => [...m]
    .map(([reason, hosts]) => ({ reason, hosts }))
    .sort((a, b) => b.hosts - a.hosts || a.reason.localeCompare(b.reason))
  cov.failedReasons = sorted(reasons.failed)
  cov.partialReasons = sorted(reasons.partial)
  return cov
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryGraphql(session: any, pid: string) {
  const endpointsRes = await session.run(
    `MATCH (e:Endpoint {project_id: $pid, is_graphql: true})
     RETURN e.full_url AS url,
            coalesce(e.graphql_introspection_enabled, false) AS introspectionEnabled,
            coalesce(e.graphql_schema_extracted, false) AS schemaExtracted,
            coalesce(e.graphql_queries_count, 0) AS queriesCount,
            coalesce(e.graphql_mutations_count, 0) AS mutationsCount,
            coalesce(e.graphql_subscriptions_count, 0) AS subscriptionsCount,
            e.graphql_schema_hash AS schemaHash
     ORDER BY introspectionEnabled DESC, queriesCount DESC
     LIMIT 50`,
    { pid }
  )
  const bySevRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid}) WHERE v.source IN ['graphql_scan', 'graphql_cop'] AND ${notMuted('v')} AND ${reportCountable('v')}
     RETURN v.severity AS severity, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const byTypeRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid}) WHERE v.source IN ['graphql_scan', 'graphql_cop'] AND ${notMuted('v')} AND ${reportCountable('v')}
     RETURN v.vulnerability_type AS vulnerabilityType, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid}) WHERE v.source IN ['graphql_scan', 'graphql_cop'] AND ${notMuted('v')} AND ${reportCountable('v')}
     OPTIONAL MATCH (e:Endpoint)-[:HAS_VULNERABILITY]->(v)
     RETURN coalesce(e.full_url, v.endpoint, '') AS endpoint,
            v.vulnerability_type AS vulnerabilityType,
            v.severity AS severity,
            v.source AS source,
            coalesce(v.title, v.name) AS title,
            v.description AS description,
            v.evidence AS evidence
     ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END
     LIMIT 50`,
    { pid }
  )

  const endpoints: GraphqlEndpointRecord[] = endpointsRes.records.map((r: ReportRecord) => ({
    url: (r.get('url') as string) || '',
    introspectionEnabled: !!r.get('introspectionEnabled'),
    schemaExtracted: !!r.get('schemaExtracted'),
    queriesCount: toNum(r.get('queriesCount')),
    mutationsCount: toNum(r.get('mutationsCount')),
    subscriptionsCount: toNum(r.get('subscriptionsCount')),
    schemaHash: r.get('schemaHash') as string | null,
  }))
  const totalFindings = bySevRes.records.reduce((s: number, r: ReportRecord) => s + toNum(r.get('count')), 0)

  return {
    totalFindings,
    endpointsTested: endpoints.length,
    introspectionEnabled: endpoints.filter(e => e.introspectionEnabled).length,
    bySeverity: bySevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    byType: byTypeRes.records.map((r: ReportRecord) => ({
      vulnerabilityType: (r.get('vulnerabilityType') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    endpoints,
    findings: findingsRes.records.map((r: ReportRecord) => {
      const evidence = r.get('evidence') as string | null
      // Extract the graphql-cop cURL reproducer from the evidence JSON if present.
      let curlVerify: string | null = null
      if (evidence) {
        try {
          const parsed = JSON.parse(evidence)
          if (parsed && typeof parsed.curl_verify === 'string') {
            curlVerify = parsed.curl_verify
          }
        } catch { /* evidence isn't valid JSON; leave curlVerify null */ }
      }
      return {
        endpoint: (r.get('endpoint') as string) || '',
        vulnerabilityType: (r.get('vulnerabilityType') as string) || 'unknown',
        severity: (r.get('severity') as string) || 'unknown',
        source: (r.get('source') as string) || 'graphql_scan',
        title: (r.get('title') as string) || 'GraphQL Finding',
        description: r.get('description') as string | null,
        evidence,
        curlVerify,
      }
    }),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryVhostSni(session: any, pid: string) {
  const bySevRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'vhost_sni_enum'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN v.severity AS severity, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const byLayerRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'vhost_sni_enum'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN coalesce(v.layer, 'unknown') AS layer, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const byTypeRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'vhost_sni_enum'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN coalesce(v.type, 'unknown') AS findingType, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const ipsRes = await session.run(
    `MATCH (i:IP {project_id: $pid, vhost_sni_tested: true})
     RETURN count(i) AS ipsTested,
            sum(coalesce(i.hidden_vhost_count, 0)) AS candidatesAnomalies,
            sum(CASE WHEN coalesce(i.is_reverse_proxy, false) THEN 1 ELSE 0 END) AS reverseProxies`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'vhost_sni_enum'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN v.hostname AS hostname,
            v.ip AS ip,
            v.port AS port,
            coalesce(v.layer, 'L7') AS layer,
            coalesce(v.type, 'hidden_vhost') AS type,
            v.severity AS severity,
            v.internal_pattern_match AS internalPatternMatch,
            v.baseline_status AS baselineStatus,
            v.baseline_size AS baselineSize,
            v.observed_status AS observedStatus,
            v.observed_size AS observedSize,
            v.size_delta AS sizeDelta,
            v.description AS description,
            v.first_seen AS firstSeen,
            v.last_seen AS lastSeen
     ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
              v.hostname
     LIMIT 50`,
    { pid }
  )

  const totalFindings = bySevRes.records.reduce((s: number, r: ReportRecord) => s + toNum(r.get('count')), 0)
  const ipsRecord = ipsRes.records[0]
  const byLayer = byLayerRes.records.map((r: ReportRecord) => ({ layer: r.get('layer') as string, count: toNum(r.get('count')) }))
  const anomaliesL7 = byLayer.filter((d: { layer: string; count: number }) => d.layer === 'L7' || d.layer === 'both').reduce((s: number, d: { count: number }) => s + d.count, 0)
  const anomaliesL4 = byLayer.filter((d: { layer: string; count: number }) => d.layer === 'L4' || d.layer === 'both').reduce((s: number, d: { count: number }) => s + d.count, 0)

  return {
    totalFindings,
    ipsTested: ipsRecord ? toNum(ipsRecord.get('ipsTested')) : 0,
    candidatesTested: ipsRecord ? toNum(ipsRecord.get('candidatesAnomalies')) : 0,
    anomaliesL7,
    anomaliesL4,
    reverseProxiesDetected: ipsRecord ? toNum(ipsRecord.get('reverseProxies')) : 0,
    bySeverity: bySevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    byLayer,
    byType: byTypeRes.records.map((r: ReportRecord) => ({
      findingType: (r.get('findingType') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => ({
      hostname: (r.get('hostname') as string) || '',
      ip: (r.get('ip') as string) || null,
      port: r.get('port') != null ? toNum(r.get('port')) : null,
      layer: (r.get('layer') as string) || 'L7',
      type: (r.get('type') as string) || 'hidden_vhost',
      severity: (r.get('severity') as string) || 'info',
      internalPatternMatch: (r.get('internalPatternMatch') as string) || null,
      baselineStatus: r.get('baselineStatus') != null ? toNum(r.get('baselineStatus')) : null,
      baselineSize: r.get('baselineSize') != null ? toNum(r.get('baselineSize')) : null,
      observedStatus: r.get('observedStatus') != null ? toNum(r.get('observedStatus')) : null,
      observedSize: r.get('observedSize') != null ? toNum(r.get('observedSize')) : null,
      sizeDelta: r.get('sizeDelta') != null ? toNum(r.get('sizeDelta')) : null,
      description: (r.get('description') as string) || null,
      firstSeen: (r.get('firstSeen') as string) || null,
      lastSeen: (r.get('lastSeen') as string) || null,
    })),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function queryTlsx(session: any, pid: string) {
  // Reads the FIXED anchors from Phase 0 (BaseURL OR IP), or it reproduces the
  // empty-certificate-health bug this work exists to fix.
  //
  // Split into an AGGREGATE and a BOUNDED list, matching every other query in
  // this file. Pulling every Certificate row and slicing in JS made report
  // generation scale with the certificate population -- exactly the population
  // tlsx exists to grow.
  const ANCHORED = `MATCH (c:Certificate {project_id: $pid})
     WHERE (:BaseURL {project_id: $pid})-[:HAS_CERTIFICATE]->(c)
        OR (:IP {project_id: $pid})-[:HAS_CERTIFICATE]->(c)
     WITH DISTINCT c,
          CASE WHEN c.not_after IS NOT NULL
               THEN datetime(replace(c.not_after, 'Z', '+00:00'))
               ELSE null END AS expiry
     WITH c,
          coalesce(c.expired, false) OR (expiry IS NOT NULL AND expiry < datetime()) AS expired,
          coalesce(c.self_signed, false) AS selfSigned,
          coalesce(c.mismatched, false) AS mismatched,
          coalesce(c.wildcard, false) AS wildcard,
          (expiry IS NOT NULL AND expiry >= datetime()
             AND expiry < datetime() + duration('P30D')) AS expiringSoon`

  const totalsRes = await session.run(
    `${ANCHORED}
     RETURN count(c) AS total,
            count(CASE WHEN expired THEN 1 END) AS expired,
            count(CASE WHEN selfSigned THEN 1 END) AS selfSigned,
            count(CASE WHEN mismatched THEN 1 END) AS mismatched,
            count(CASE WHEN wildcard THEN 1 END) AS wildcard,
            count(CASE WHEN expiringSoon THEN 1 END) AS expiringSoon`,
    { pid }
  )
  const t = totalsRes.records[0]

  const issuerRes = await session.run(
    `${ANCHORED}
     WITH coalesce(c.issuer, 'Unknown') AS issuer, count(*) AS count
     RETURN issuer, count ORDER BY count DESC LIMIT 10`,
    { pid }
  )

  // Posture problems first, then a stable tiebreak so the capped list does not
  // reshuffle between two runs of the same report.
  const listRes = await session.run(
    `${ANCHORED}
     WITH c, expired, selfSigned, mismatched, wildcard, expiringSoon,
          CASE WHEN expired OR selfSigned OR mismatched OR expiringSoon OR wildcard
               THEN 1 ELSE 0 END AS notable
     RETURN c.subject_cn AS subjectCn, c.issuer AS issuer, c.san AS san,
            c.not_after AS notAfter, c.source AS source,
            expired, selfSigned, mismatched, wildcard
     ORDER BY notable DESC, coalesce(c.subject_cn, c.cert_key) ASC
     LIMIT 50`,
    { pid }
  )

  const num = (v: unknown) => toNum(v)
  return {
    totalCertificates: t ? num(t.get('total')) : 0,
    expired: t ? num(t.get('expired')) : 0,
    selfSigned: t ? num(t.get('selfSigned')) : 0,
    mismatched: t ? num(t.get('mismatched')) : 0,
    wildcard: t ? num(t.get('wildcard')) : 0,
    expiringSoon: t ? num(t.get('expiringSoon')) : 0,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    topIssuers: issuerRes.records.map((r: any) => ({
      issuer: (r.get('issuer') as string) || 'Unknown',
      count: num(r.get('count')),
    })),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    findings: listRes.records.map((r: any) => {
      const san = r.get('san')
      return {
        subjectCn: (r.get('subjectCn') as string) || null,
        issuer: (r.get('issuer') as string) || null,
        sanCount: Array.isArray(san) ? san.length : 0,
        notAfter: (r.get('notAfter') as string) || null,
        expired: r.get('expired') === true,
        selfSigned: r.get('selfSigned') === true,
        mismatched: r.get('mismatched') === true,
        wildcard: r.get('wildcard') === true,
        source: (r.get('source') as string) || null,
      }
    }),
  }
}


// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryWebCachePoison(session: any, pid: string) {
  const bySevRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'cache_poisoning'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN v.severity AS severity, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const byImpactRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'cache_poisoning'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN coalesce(v.cache_impact, 'unknown') AS impact, count(v) AS count ORDER BY count DESC`,
    { pid }
  )
  const tierRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'cache_poisoning'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN coalesce(v.confidence_tier, 'Tentative') AS tier, count(v) AS count`,
    { pid }
  )
  const findingsRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'cache_poisoning'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN coalesce(v.endpoint, v.matched_at) AS endpoint,
            v.cache_header AS cacheHeader,
            v.cache_param AS cacheParam,
            coalesce(v.cache_impact, 'unknown') AS cacheImpact,
            coalesce(v.cache_technique, 'unknown') AS cacheTechnique,
            v.severity AS severity,
            v.confidence AS confidence,
            coalesce(v.confidence_tier, 'Tentative') AS confidenceTier,
            v.source_engine AS sourceEngine,
            v.poc_link AS pocLink,
            v.description AS description
     ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
              v.confidence DESC
     LIMIT 50`,
    { pid }
  )

  const totalFindings = bySevRes.records.reduce((s: number, r: ReportRecord) => s + toNum(r.get('count')), 0)
  const tierCounts = new Map<string, number>(
    tierRes.records.map((r: ReportRecord) => [r.get('tier') as string, toNum(r.get('count'))] as [string, number])
  )

  return {
    totalFindings,
    confirmed: tierCounts.get('Confirmed') || 0,
    strong: tierCounts.get('Strong') || 0,
    bySeverity: bySevRes.records.map((r: ReportRecord) => ({
      severity: (r.get('severity') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    byImpact: byImpactRes.records.map((r: ReportRecord) => ({
      impact: (r.get('impact') as string) || 'unknown',
      count: toNum(r.get('count')),
    })),
    findings: findingsRes.records.map((r: ReportRecord) => ({
      endpoint: (r.get('endpoint') as string) || '',
      cacheHeader: (r.get('cacheHeader') as string) || null,
      cacheParam: (r.get('cacheParam') as string) || null,
      cacheImpact: (r.get('cacheImpact') as string) || 'unknown',
      cacheTechnique: (r.get('cacheTechnique') as string) || 'unknown',
      severity: (r.get('severity') as string) || 'medium',
      confidence: r.get('confidence') != null ? toNum(r.get('confidence')) : null,
      confidenceTier: (r.get('confidenceTier') as string) || 'Tentative',
      sourceEngine: (r.get('sourceEngine') as string) || null,
      pocLink: (r.get('pocLink') as string) || null,
      description: (r.get('description') as string) || null,
    })),
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryAiSurface(session: any, pid: string) {
  // Rollup of Endpoint nodes carrying AI annotations from the resource_enum
  // classifier (lap-2). Excludes 'non-llm' (the explicit "matched nothing"
  // sentinel) since that would dilute the summary.
  const rollup = await session.run(
    `MATCH (e:Endpoint {project_id: $pid})
     WHERE e.ai_interface_type IS NOT NULL AND e.ai_interface_type <> 'non-llm'
     RETURN e.ai_interface_type AS interfaceType, count(*) AS count
     ORDER BY count DESC`,
    { pid }
  )
  const byInterfaceType = rollup.records.map((r: { get(k: string): unknown }) => ({
    interfaceType: r.get('interfaceType') as string,
    count: ((r.get('count') as { toNumber?: () => number })?.toNumber?.()) ?? (r.get('count') as number) ?? 0,
  }))
  const totalAiEndpoints = byInterfaceType.reduce((s: number, x: { count: number }) => s + x.count, 0)

  const ragRes = await session.run(
    `MATCH (e:Endpoint {project_id: $pid}) WHERE e.is_ai_rag_ingest = true
     RETURN count(e) AS n`,
    { pid }
  )
  const ragIngestEndpoints = ((ragRes.records[0]?.get('n') as { toNumber?: () => number })?.toNumber?.()) ?? (ragRes.records[0]?.get('n') as number) ?? 0

  const paramRes = await session.run(
    `MATCH (p:Parameter {project_id: $pid}) WHERE p.is_ai_prompt_injectable = true
     RETURN count(p) AS n`,
    { pid }
  )
  const promptInjectableParams = ((paramRes.records[0]?.get('n') as { toNumber?: () => number })?.toNumber?.()) ?? (paramRes.records[0]?.get('n') as number) ?? 0

  // Per-endpoint detail (cap 50)
  const detail = await session.run(
    `MATCH (b:BaseURL {project_id: $pid})-[:HAS_ENDPOINT]->(e:Endpoint)
     WHERE (e.ai_interface_type IS NOT NULL AND e.ai_interface_type <> 'non-llm')
        OR e.is_ai_rag_ingest = true
     OPTIONAL MATCH (e)-[:HAS_PARAMETER]->(p:Parameter)
       WHERE p.is_ai_prompt_injectable = true
     WITH b, e, collect(DISTINCT p.name) AS promptParams
     RETURN b.url AS baseUrl, e.path AS path, e.ai_interface_type AS interfaceType,
            COALESCE(e.is_ai_rag_ingest, false) AS isRagIngest, promptParams
     ORDER BY interfaceType, baseUrl, path
     LIMIT 50`,
    { pid }
  )
  const findings: AiSurfaceRecord[] = detail.records.map((r: { get(k: string): unknown }) => {
    const promptParams = (r.get('promptParams') as string[]) || []
    return {
      baseUrl: (r.get('baseUrl') as string) || '',
      path: (r.get('path') as string) || '/',
      interfaceType: (r.get('interfaceType') as string) || 'non-llm',
      isRagIngest: Boolean(r.get('isRagIngest')),
      promptInjectableParams: promptParams.filter(Boolean),
      hasPromptParams: promptParams.filter(Boolean).length > 0,
    }
  })

  // Central ai_surface_recon lap: MCP servers, MCP tool-poisoning findings,
  // confirmed vector DBs, and model families discovered by active probing.
  const mcpRes = await session.run(
    `MATCH (e:Endpoint {project_id: $pid}) WHERE e.ai_interface_type = 'mcp'
     RETURN count(e) AS n`,
    { pid }
  )
  const mcpServers = ((mcpRes.records[0]?.get('n') as { toNumber?: () => number })?.toNumber?.()) ?? (mcpRes.records[0]?.get('n') as number) ?? 0

  const mcpVulnRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid, source: 'ai_surface_recon'})
    WHERE ${notMuted('v')} AND ${reportCountable('v')}
     RETURN count(v) AS n`,
    { pid }
  )
  const mcpPoisoningFindings = ((mcpVulnRes.records[0]?.get('n') as { toNumber?: () => number })?.toNumber?.()) ?? (mcpVulnRes.records[0]?.get('n') as number) ?? 0

  const vdbRes = await session.run(
    `MATCH (t:Technology {project_id: $pid, category: 'ai-vector-db'})
     RETURN count(DISTINCT t) AS n`,
    { pid }
  )
  const vectorDbs = ((vdbRes.records[0]?.get('n') as { toNumber?: () => number })?.toNumber?.()) ?? (vdbRes.records[0]?.get('n') as number) ?? 0

  const famRes = await session.run(
    `MATCH (e:Endpoint {project_id: $pid}) WHERE e.ai_model_family_guess IS NOT NULL
     RETURN DISTINCT e.ai_model_family_guess AS fam`,
    { pid }
  )
  const modelFamilies = famRes.records.map((r: { get(k: string): unknown }) => r.get('fam') as string).filter(Boolean)

  // AI Attack Surface findings (garak/pyrit/giskard/promptfoo): the normalized
  // Vulnerability nodes written by the attack tools. Pulled raw, then corroborated
  // across tools by (OWASP-LLM id, target) into one row per confirmed vuln (§9).
  const num = (v: unknown): number | null => {
    if (v == null) return null
    if (typeof v === 'number') return v
    const o = v as { toNumber?: () => number; low?: number }
    return o.toNumber?.() ?? o.low ?? null
  }
  const attackRes = await session.run(
    `MATCH (v:Vulnerability {project_id: $pid})
     WHERE v.source IN ['garak', 'pyrit', 'giskard', 'promptfoo'] AND ${notMuted('v')} AND ${reportCountable('v')}
     OPTIONAL MATCH (parent)-[:HAS_VULNERABILITY]->(v)
     WITH v, parent
     RETURN v.source AS source, v.severity AS severity, v.type AS type,
            v.ai_owasp_llm_id AS owaspLlmId, v.ai_asr AS asr, v.ai_trials AS trials,
            v.ai_payload_class AS payloadClass, v.ai_transcript_ref AS transcriptRef,
            v.evidence AS evidence, v.ai_probe_pack_version AS probePackVersion,
            coalesce(parent.baseurl, parent.url, parent.name, v.ai_target_url) AS target,
            parent.path AS endpointPath,
            v.updated_at AS updatedAt
     ORDER BY v.ai_asr DESC
     LIMIT 2000`,
    { pid }
  )
  const rawAttack: RawAttackRow[] = attackRes.records.map((r: { get(k: string): unknown }) => ({
    source: (r.get('source') as string) || '',
    severity: (r.get('severity') as string) || 'info',
    type: (r.get('type') as string) || null,
    owaspLlmId: (r.get('owaspLlmId') as string) || null,
    asr: num(r.get('asr')),
    trials: num(r.get('trials')),
    payloadClass: (r.get('payloadClass') as string) || null,
    transcriptRef: (r.get('transcriptRef') as string) || null,
    evidence: (r.get('evidence') as string) || null,
    probePackVersion: (r.get('probePackVersion') as string) || null,
    target: (r.get('target') as string) || null,
    endpointPath: (r.get('endpointPath') as string) || null,
    updatedAt: r.get('updatedAt') ?? null,
  }))
  const attackFindings = corroborateAttackFindings(rawAttack)
  const attackToolsRun = [...new Set(rawAttack.map(r => r.source).filter(Boolean))].sort()

  return {
    totalAiEndpoints,
    ragIngestEndpoints,
    promptInjectableParams,
    mcpServers,
    mcpPoisoningFindings,
    vectorDbs,
    modelFamilies,
    byInterfaceType,
    findings,
    attackFindings,
    attackToolsRun,
  }
}


// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function queryOtx(session: any, pid: string) {
  const pulseRes = await session.run(
    `MATCH (ip:IP {project_id: $pid})-[:APPEARS_IN_PULSE]->(tp:ThreatPulse)
     RETURN tp.name AS name, tp.adversary AS adversary,
            tp.malware_families AS malwareFamilies,
            tp.attack_ids AS attackIds, tp.tlp AS tlp,
            tp.targeted_countries AS targetedCountries,
            ip.address AS indicator
     UNION
     MATCH (d:Domain {project_id: $pid})-[:APPEARS_IN_PULSE]->(tp:ThreatPulse)
     RETURN tp.name AS name, tp.adversary AS adversary,
            tp.malware_families AS malwareFamilies,
            tp.attack_ids AS attackIds, tp.tlp AS tlp,
            tp.targeted_countries AS targetedCountries,
            d.domain AS indicator
     ORDER BY name
     LIMIT 30`,
    { pid }
  )
  const malwareRes = await session.run(
    `MATCH (ip:IP {project_id: $pid})-[:ASSOCIATED_WITH_MALWARE]->(m:Malware)
     RETURN m.hash AS hash, m.hash_type AS hashType,
            m.file_type AS fileType, m.file_name AS fileName,
            m.source AS source, ip.address AS indicator
     UNION
     MATCH (d:Domain {project_id: $pid})-[:ASSOCIATED_WITH_MALWARE]->(m:Malware)
     RETURN m.hash AS hash, m.hash_type AS hashType,
            m.file_type AS fileType, m.file_name AS fileName,
            m.source AS source, d.domain AS indicator
     LIMIT 30`,
    { pid }
  )
  const enrichedRes = await session.run(
    `MATCH (ip:IP {project_id: $pid})
     WHERE ip.otx_enriched = true
     RETURN count(ip) AS enrichedIps`,
    { pid }
  )

  const pulses = pulseRes.records.map((r: ReportRecord) => ({
    name: (r.get('name') as string) || 'Unknown',
    adversary: r.get('adversary') as string | null,
    malwareFamilies: (r.get('malwareFamilies') as string[]) || [],
    attackIds: (r.get('attackIds') as string[]) || [],
    tlp: r.get('tlp') as string | null,
    targetedCountries: (r.get('targetedCountries') as string[]) || [],
    ipAddress: r.get('indicator') as string | null,
  }))

  const adversaryList: string[] = []
  for (const p of pulses) {
    if (p.adversary && !adversaryList.includes(p.adversary)) adversaryList.push(p.adversary)
  }
  const adversaries = adversaryList

  return {
    totalPulses: pulses.length,
    totalMalware: malwareRes.records.length,
    enrichedIps: toNum(enrichedRes.records[0]?.get('enrichedIps')),
    adversaries,
    pulses,
    malware: malwareRes.records.map((r: ReportRecord) => ({
      hash: (r.get('hash') as string) || '',
      hashType: r.get('hashType') as string | null,
      fileType: r.get('fileType') as string | null,
      fileName: r.get('fileName') as string | null,
      source: r.get('source') as string | null,
      ipAddress: r.get('indicator') as string | null,
    })),
  }
}
