/**
 * The answers of the `/api/insights/*` routes (plan §5). Shared by the routes,
 * their tests and the page. A block a route could not read is `null`, never
 * zeros: "unknown" and "none" must not look the same.
 */
import type { CoverageCounts, CoverageModule } from '@/lib/coverageStamps'
import type { Disposition } from '@/lib/triage/disposition'
import type { Grade, SecretBucket, Tier } from './vocab'

export type DispositionCounts = Record<Disposition, number>
export type TierCounts = Record<Tier, number>

export interface InsightsRun {
  id: string
  status: string
  startedAt: string
  finishedAt: string | null
  /** The score model (`v3.12.0`), never the review LLM (`TriageRun.model`). */
  scoreModelVersion: string
}

export interface InsightsLiveRun {
  status: string
  phase: string | null
  progress: number | null
  startedAt: string
}

/** One finding label: the counted set by disposition, then the three groups the counts leave out. */
export interface FlowRow extends DispositionCounts {
  label: string
  muted: number
  stale: number
  leads: number
  total: number
}

export interface CveSignals {
  /** Counted findings whose stored tier rule is "proven": the Reportable card's proven basis. */
  evidence: number
  kev: number
  epss50: number
  /** CVEs a counted, not excluded, finding cites, or that are proven. */
  corroborated: number
  associationOnly: number
}

export interface ReconGap {
  domain: string | null
  source: string
  module: string | null
  reason: string | null
  hosts: number | null
}

export interface InsightsSummary {
  run: InsightsRun | null
  liveRun: InsightsLiveRun | null
  /** Some counted row carries a triage_run_id; null when it could not be read. */
  triaged: boolean | null
  /** The counted set (plan §3). */
  total: number | null
  disposition: DispositionCounts | null
  blockers: { blocker: string; count: number }[] | null
  judged: { personFalsePositive: number; personDuplicate?: number; resolved: number; aiFlagged: number } | null
  infoSplit: { publicKeys: number } | null
  /** Ranked, not triaged yet, likely false positive, resolved; Priority Board data (triage:read). */
  sections: [number, number, number, number] | null
  tiers: TierCounts | null
  reportableTiers: TierCounts | null
  decidedBy: { rules: number; review: number; person: number } | null
  leadsPending: number | null
  stale: number | null
  muted: number | null
  /** The RedAmon agent's own counted findings (`source: 'agent'`), and how many are reportable. */
  agentFindings: { total: number; reportable: number } | null
  flow: FlowRow[] | null
  cveSignals: CveSignals | null
  coverage: Record<CoverageModule, CoverageCounts> | null
  reconGaps: { gaps: ReconGap[]; skippedHosts: number; nucleiTruncated: boolean } | null
  /** Attack chains, counted the report's way (a titled AttackChain); the portfolio's chain column. */
  chains: number | null
  /** Whether the caller holds triage:read: without it the board blocks are null and the page says why. */
  boardRead: boolean
  /** The caller's access, for the access chip; `raw` = reaches R* (step content shown). */
  access: { level: 'owner' | 'write' | 'read'; raw: boolean }
}

// ── /api/insights/findings ───────────────────────────────────────────────────

export interface TierDispRow extends DispositionCounts { tier: Tier }
export interface LabelDispRow extends DispositionCounts { label: string }
export interface SourceDispRow extends DispositionCounts { source: string }
export interface SecretRow extends Record<SecretBucket, number> { label: string }

export interface FindingsCharts {
  /** Ranked (section 0) counted findings; 0 shows the "no ranked finding yet" states. Null: unreadable. */
  ranked: number | null
  tierDisp: TierDispRow[] | null
  blockers: { blocker: string; count: number }[] | null
  decidedBy: { rules: number; review: number; person: number } | null
  ai: { real: number; doubtful: number; unclear: number; false_positive: number } | null
  aiFlagged: number | null
  scatter: { id: string; label: string; nodeId: string; L: number; I: number; R: number; tier: Tier; name: string; host: string; score: number }[] | null
  hist: { lo: number; count: number }[] | null
  byLabel: LabelDispRow[] | null
  sources: SourceDispRow[] | null
  secretRows: SecretRow[] | null
  fixes: { key: string; fix: string | null; best: string; bestLabel: string; hosts: number; reportable: number; candidate: number; info: number; total: number }[] | null
  hosts: { host: string; reportable: number; candidate: number; info: number; total: number }[] | null
}

// ── /api/insights/cves ───────────────────────────────────────────────────────

export interface CveCitation { findingId: string; label: string; source: string | null; disposition: Disposition }

export interface CveRow {
  id: string
  cvss: number | null
  severity: string | null
  kev: boolean | null
  epss: number | null
  has_poc: boolean | null
  has_template: boolean | null
  intelAt: string | null
  cwe: string | null
  cweName: string | null
  techNodeId: string | null
  tech: string | null
  version: string | null
  hosts: string[]
  hostCount: number
  grade: Grade
  citedBy: CveCitation[]
}

export interface ProofEvidence {
  kind: string
  findingId: string
  label: string
  nodeId: string
  title: string
  target: string
  cves: string[]
  text: string
}

export interface CvesAnswer {
  kpis: { total: number; kev: number; epss50: number; poc: number; noIntel: number; corroborated: number; proven: number }
  /** Null when the proof list could not be read. */
  evidence: ProofEvidence[] | null
  rows: CveRow[]
  next: string | null
  /** More CVEs exist than the route reads (CVE_CAP). */
  truncated: boolean
  /** Null when where the technologies were seen could not be read. */
  techs: { techNodeId: string; tech: string; version: string | null; cves: number; kev: number; maxEpss: number | null; hosts: number }[] | null
  ladder: { step: string; cls: 'general' | 'scanner' | 'proven'; count: number }[]
  cwes: { cwe: string; name: string | null; count: number }[]
  scatter: { id: string; cvss: number; epss: number; kev: boolean; tech: string; grade: Grade }[]
  severityGrade: ({ severity: string } & Record<Grade, number>)[]
  hostsTop: { host: string; kev: number; other: number }[] | null
}

// ── /api/insights/surface ────────────────────────────────────────────────────

export interface SurfaceAnswer {
  ipMode: boolean
  counts: {
    domains: number; subdomains: number; subdomainsResolved: number; ips: number; ports: number; portsPassiveOnly: number
    services: number; baseUrls: number; endpoints: number; endpointsDeclaredOnly: number; endpointsQuarantined: number
    parameters: number; parametersDeclaredOnly: number; technologies: number; techWithCves: number; certificates: number
  }
  domain: { name: string; isWildcardZone: boolean } | null
  subdomainStatus: { status: string; label: string; count: number }[]
  ipOwnership: { dedicated: number; shared_edge: number; unknown: number; cdn: { name: string; count: number }[] }
  ports: { number: number; service: string; hosts: number; cls: 'web' | 'admin' | 'database' | 'other'; passiveOnly: number }[]
  services: { service: string; product: string; version: string | null; port: number; hosts: number; cves: number; kev: number }[]
  endpointCategories: { category: string; observed: number; declaredOnly: number; quarantined: number; anon2xx: number }[]
  parameterCategories: { category: string; count: number }[]
  certificates: { total: number; expired: number; expiringSoon: number; selfSigned: number; mismatched: number }
  origins: { originsFound: number; wafBypass: number }
  graphql: { endpoints: number; introspection: number; ideExposed: number }
  ipHostnames: { scanned: number; recorded: number; reasons: { reason: string; count: number }[] } | null
}

// ── /api/insights/chains ─────────────────────────────────────────────────────

export interface ChainListRow {
  chainId: string
  title: string
  status: string | null
  pathType: string | null
  phases: string[]
  steps: number
  ok: number
  findings: number
  failures: number
  /** The agent's own unmuted vulnerabilities this chain's findings are on the Priority Board as. */
  boardFindings: number
  updatedAt: string | null
}

export interface ChainStepRow {
  iteration: number | null
  phase: string | null
  tool: string | null
  success: boolean | null
  targets: string[]
  /** Step output; `null` below raw-data access (stripped), never an empty string. */
  output: string | null
  /** `board`: the name of the agent vulnerability the finding is on the Priority Board as. */
  produced: { type: string | null; title: string | null; confirms: string | null; board: string | null }[]
  failures: { type: string | null; tool: string | null; lesson: string | null }[]
}

export interface ChainsAnswer {
  raw: boolean
  kpis: {
    chains: number; active: number; completed: number; aborted: number
    steps: number; ok: number; failed: number; findings: number; confirms: number; confirmsProof: number
    /** The agent's own vulnerabilities the chains' findings are on the Priority Board as. */
    promoted: number
  }
  chains: ChainListRow[]
  findingTypes: { type: string; count: number; proof: boolean }[]
  failures: { chainId: string; chain: string; type: string | null; tool: string | null; lesson: string | null }[]
  tools: { tool: string; uses: number; succeeded: number }[]
  activity: { date: string; succeeded: number; failed: number; findings: number }[]
  /** With `chain=`: that chain's ordered steps. */
  steps?: ChainStepRow[]
  /** With `chain=`: what that chain found, and its failures. */
  chainFindings?: { type: string | null; title: string | null; severity: string | null; confirms: string | null; board: string | null }[]
  chainFailures?: { type: string | null; tool: string | null; lesson: string | null }[]
  finalOutcome?: string | null
}
