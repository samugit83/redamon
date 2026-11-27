/**
 * The CVEs & exploits tab (plan §5.3), and the CVE line of the summary.
 *
 * Three graph reads, then everything else here, pure:
 *   - the proof set: CVEs a GVM active check exploited, or a proof-grade agent
 *     finding is about (score_model.is_proven's reading);
 *   - the citations: CVE ids the counted findings name, with their dispositions;
 *   - the CVE rows: every CVE known for a technology of the project.
 * A CVE is "proven" in the proof set, a "scanner" hit when a counted finding
 * that is not excluded cites it, else "association" only.
 *
 * Intel (`kev`, `epss_score`, `has_poc`, `has_template`) is cached on the GLOBAL
 * CVE node by a triage run's intel step; it is null here unless `intel_at` is
 * set, so the page says "intel not looked up", never 0.
 */
import { int } from 'neo4j-driver'
import type { Disposition } from '@/lib/triage/disposition'
import {
  cveCitationsCypher, cveRowsCypher, proofEvidenceCountCypher, proofEvidenceCypher, provenCvesCypher, techHostsCypher,
  toNum, toNumOrNull, type TenantKeys,
} from './queries'
import { AGENT_PROOF_KIND, GRADES, SEVERITIES, type Grade } from './vocab'
import type { CveCitation, CveRow, CvesAnswer, ProofEvidence } from './types'

export const CVE_CAP = 5000
export const CITATION_CAP = 20000
export const EVIDENCE_CAP = 50
export const PAGE_SIZE = 50
export const SCATTER_CAP = 300
export const HOST_CAP = 50
export const TECHS_CAP = 12
export const CWES_CAP = 8
export const HOSTS_TOP_CAP = 8

export const CVE_FILTERS = ['all', 'kev', 'epss', 'hit', 'proven', 'assoc'] as const
export type CveFilter = (typeof CVE_FILTERS)[number]

type Rec = { get: (key: string) => unknown }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Session = { run: (cypher: string, params?: Record<string, unknown>) => Promise<{ records: any[] }> }

export interface RawCve {
  id: string
  cvss: number | null
  severity: string | null
  kev: boolean | null
  epss: number | null
  hasPoc: boolean | null
  hasTemplate: boolean | null
  intelAt: string | null
  cwe: string | null
  cweName: string | null
  techIds: string[]
}

export interface TechHosts {
  techNodeId: string
  name: string
  version: string | null
  hosts: string[]
  hostCount: number
  cves: number
}

export interface CveCore {
  proven: Set<string>
  citations: Map<string, { scannerHit: boolean; citedBy: CveCitation[] }>
  cves: RawCve[]
  /** More CVEs exist than the cap read: the page says so. */
  truncated: boolean
}

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null)

export async function readCveCore(session: Session, keys: TenantKeys): Promise<CveCore> {
  const provenRes = await session.run(provenCvesCypher(), { ...keys })
  const proven = new Set<string>(((provenRes.records[0]?.get('proven') as unknown[]) ?? [])
    .filter((x): x is string => typeof x === 'string'))
  const citeRes = await session.run(cveCitationsCypher(), { ...keys, citationCap: int(CITATION_CAP) })
  const citations = new Map<string, { scannerHit: boolean; citedBy: CveCitation[] }>()
  for (const r of citeRes.records as Rec[]) {
    const id = str(r.get('cve'))
    if (!id) continue
    const citedBy = ((r.get('citedBy') as unknown[]) ?? []).flatMap((c): CveCitation[] => {
      if (!c || typeof c !== 'object') return []
      const o = c as Record<string, unknown>
      const findingId = str(o.findingId)
      return findingId ? [{
        findingId, label: str(o.label) ?? '', source: str(o.source), disposition: (str(o.disposition) ?? 'candidate') as Disposition,
      }] : []
    })
    citations.set(id, { scannerHit: r.get('scannerHit') === true, citedBy })
  }
  const rowsRes = await session.run(cveRowsCypher(), { ...keys, cveCap: int(CVE_CAP + 1) })
  const all = (rowsRes.records as Rec[]).map((r): RawCve => {
    const intelAt = str(r.get('intelAt'))
    const looked = intelAt !== null
    return {
      id: String(r.get('id') ?? ''),
      cvss: toNumOrNull(r.get('cvss')),
      severity: str(r.get('severity')),
      kev: looked ? bool(r.get('kev')) ?? false : null,
      epss: looked ? toNumOrNull(r.get('epss')) : null,
      hasPoc: looked ? bool(r.get('hasPoc')) : null,
      hasTemplate: looked ? bool(r.get('hasTemplate')) : null,
      intelAt,
      cwe: str(r.get('cwe')),
      cweName: str(r.get('cweName')),
      techIds: ((r.get('techIds') as unknown[]) ?? []).map(String),
    }
  }).filter(c => c.id.toUpperCase().startsWith('CVE-'))
  return { proven, citations, cves: all.slice(0, CVE_CAP), truncated: all.length > CVE_CAP }
}

export async function readTechHosts(session: Session, keys: TenantKeys): Promise<TechHosts[]> {
  const res = await session.run(techHostsCypher(), { ...keys, hostCap: int(HOST_CAP) })
  return (res.records as Rec[]).map(r => ({
    techNodeId: String(r.get('techNodeId') ?? ''),
    name: str(r.get('name')) ?? 'Unknown',
    version: str(r.get('version')),
    hosts: ((r.get('hosts') as unknown[]) ?? []).filter((h): h is string => typeof h === 'string' && h !== ''),
    hostCount: toNum(r.get('hostCount')),
    cves: toNum(r.get('cves')),
  }))
}

/** "Demonstrated by the RedAmon agent (exploit success)": the agent arm's proof line. */
export function agentProofText(proofType: string | null): string {
  const type = proofType ? proofType.replace(/_/g, ' ') : ''
  return `Demonstrated by the RedAmon agent${type ? ` (${type})` : ''}`
}

/**
 * Where a proven finding's proof came from, the way score_model.is_proven finds
 * it. An agent finding is never proven by a CONFIRMS edge (no chain confirms
 * the agent's own claim): its proof is the flag the agent's writer stored.
 */
export function proofKind(r: {
  label: string; gvm: boolean; cfType: string | null; validated: boolean; malicious: boolean; agentProven?: boolean
}): string {
  if (r.gvm || r.label === 'ExploitGvm') return 'GVM active check'
  if (r.agentProven) return AGENT_PROOF_KIND
  if (r.cfType) return r.cfType === 'exploit_success' ? 'Agent exploit' : 'Agent confirmed'
  if (r.validated) return 'Provider validated'
  if (r.malicious) return 'Malicious verdict'
  return 'Proven CVE'
}

const PROOF_TEXT: Record<string, string> = {
  'GVM active check': 'A GVM active check (QoD 100) exploited it on the exact IP and port',
  'Provider validated': 'The owning provider accepted the credential',
  'Malicious verdict': 'Listed as malware (an OSV MAL- advisory or a malicious verdict)',
  'Proven CVE': 'A CVE it cites was exploited on this target',
}

export async function readProofEvidence(session: Session, keys: TenantKeys): Promise<ProofEvidence[]> {
  const res = await session.run(proofEvidenceCypher(), { ...keys, evidenceCap: int(EVIDENCE_CAP) })
  return (res.records as Rec[]).map(r => {
    const row = {
      label: str(r.get('label')) ?? '', gvm: r.get('gvm') === true, cfType: str(r.get('cfType')),
      validated: r.get('validated') === true, malicious: r.get('malicious') === true,
      agentProven: r.get('agentProven') === true,
    }
    const kind = proofKind(row)
    const cves = [...new Set(((r.get('cves') as unknown[]) ?? [])
      .map(x => String(x ?? '').trim().toUpperCase()).filter(x => x.startsWith('CVE-')))]
    return {
      kind,
      findingId: String(r.get('findingId') ?? ''),
      label: row.label,
      nodeId: String(r.get('nodeId') ?? ''),
      title: str(r.get('title')) ?? '',
      target: str(r.get('target')) ?? '',
      cves,
      text: kind === AGENT_PROOF_KIND ? agentProofText(str(r.get('agentProofType')))
        : row.cfType ? (str(r.get('cfTitle')) ?? 'The agent confirmed it') : PROOF_TEXT[kind],
    }
  })
}

/** How many findings carry recorded proof: the same set as the evidence list, uncapped. */
export async function readProofEvidenceCount(session: Session, keys: TenantKeys): Promise<number> {
  const res = await session.run(proofEvidenceCountCypher(), { ...keys })
  return toNum(res.records[0]?.get('total'))
}

export function gradeOf(id: string, core: Pick<CveCore, 'proven' | 'citations'>): Grade {
  if (core.proven.has(id)) return 'proven'
  return core.citations.get(id)?.scannerHit ? 'scanner' : 'association'
}

/** The CVSS severity, from the node, else from the score (severity is often unset on CVE nodes). */
export function severityOf(c: Pick<RawCve, 'severity' | 'cvss'>): string {
  const s = (c.severity ?? '').toLowerCase()
  if ((SEVERITIES as readonly string[]).includes(s)) return s
  const v = c.cvss
  if (v === null) return 'unknown'
  if (v >= 9) return 'critical'
  if (v >= 7) return 'high'
  if (v >= 4) return 'medium'
  if (v > 0) return 'low'
  return 'unknown'
}

const GRADE_RANK: Record<Grade, number> = { proven: 0, scanner: 1, association: 2 }

function matches(row: CveRow, filter: CveFilter, q: string | null): boolean {
  const byFilter = filter === 'all' ||
    (filter === 'kev' && row.kev === true) ||
    (filter === 'epss' && row.epss !== null && row.epss >= 0.1) ||
    (filter === 'hit' && row.grade !== 'association') ||
    (filter === 'proven' && row.grade === 'proven') ||
    (filter === 'assoc' && row.grade === 'association')
  if (!byFilter) return false
  if (!q) return true
  const hay = `${row.id} ${row.tech ?? ''} ${row.version ?? ''} ${row.cwe ?? ''} ${row.cweName ?? ''} ${row.hosts.join(' ')}`.toLowerCase()
  return hay.includes(q.toLowerCase())
}

export interface CveQuery {
  filter: CveFilter
  q: string | null
  /** The offset to start the page at, as the previous page's `next` returned it. */
  cursor: number
}

/** Every CVE graded and joined to where its technology was seen, in the table's order. */
export function gradedRows(core: CveCore, techs: TechHosts[]): CveRow[] {
  const techById = new Map(techs.map(t => [t.techNodeId, t]))
  const rows = core.cves.map((c): CveRow => {
    const carried = c.techIds.map(id => techById.get(id)).filter((t): t is TechHosts => !!t)
      .sort((a, b) => b.hostCount - a.hostCount || a.name.localeCompare(b.name))
    const hosts = [...new Set(carried.flatMap(t => t.hosts))]
    const top = carried[0]
    return {
      id: c.id, cvss: c.cvss, severity: severityOf(c), kev: c.kev, epss: c.epss,
      has_poc: c.hasPoc, has_template: c.hasTemplate, intelAt: c.intelAt,
      cwe: c.cwe, cweName: c.cweName,
      techNodeId: top?.techNodeId ?? null, tech: top?.name ?? null, version: top?.version ?? null,
      hosts: hosts.slice(0, 3), hostCount: hosts.length,
      grade: gradeOf(c.id, core),
      citedBy: core.citations.get(c.id)?.citedBy ?? [],
    }
  })
  return rows.sort((a, b) =>
    GRADE_RANK[a.grade] - GRADE_RANK[b.grade] ||
    Number(b.kev === true) - Number(a.kev === true) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    (b.cvss ?? -1) - (a.cvss ?? -1) ||
    a.id.localeCompare(b.id))
}

export interface CveKpis {
  total: number; kev: number; epss50: number; poc: number; noIntel: number; corroborated: number; proven: number
}

export function cveKpis(rows: CveRow[]): CveKpis {
  return {
    total: rows.length,
    kev: rows.filter(c => c.kev === true).length,
    epss50: rows.filter(c => c.epss !== null && c.epss >= 0.5).length,
    poc: rows.filter(c => c.has_poc === true).length,
    noIntel: rows.filter(c => c.intelAt === null).length,
    corroborated: rows.filter(c => c.grade !== 'association').length,
    proven: rows.filter(c => c.grade === 'proven').length,
  }
}

/** The whole tab: KPIs, proof, one page of rows, and the chart series over every CVE. */
export function buildCvesAnswer(
  core: CveCore, techList: TechHosts[] | null, evidence: ProofEvidence[] | null, query: CveQuery,
): CvesAnswer {
  const techs = techList ?? []
  const rows = gradedRows(core, techs)
  const filtered = rows.filter(r => matches(r, query.filter, query.q))
  const start = Math.max(0, Math.min(query.cursor, filtered.length))
  const page = filtered.slice(start, start + PAGE_SIZE)
  const next = start + PAGE_SIZE < filtered.length ? String(start + PAGE_SIZE) : null

  const kpis = cveKpis(rows)
  const looked = rows.filter(c => c.intelAt !== null)
  const ladder: CvesAnswer['ladder'] = [
    { step: 'Associated with observed tech', cls: 'general', count: rows.length },
    { step: 'Intel looked up', cls: 'general', count: looked.length },
    { step: 'Public PoC exists', cls: 'general', count: kpis.poc },
    { step: 'Nuclei template exists', cls: 'general', count: rows.filter(c => c.has_template === true).length },
    { step: 'EPSS ≥ 0.10', cls: 'general', count: rows.filter(c => c.epss !== null && c.epss >= 0.1).length },
    { step: 'In CISA KEV', cls: 'general', count: kpis.kev },
    { step: 'Scanner hit on the target', cls: 'scanner', count: kpis.corroborated },
    { step: 'Proven on the target', cls: 'proven', count: kpis.proven },
  ]

  const scatter = rows
    .filter(c => c.intelAt !== null && c.epss !== null && c.cvss !== null)
    .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0) || a.id.localeCompare(b.id))
    .slice(0, SCATTER_CAP)
    .map(c => ({
      id: c.id, cvss: c.cvss as number, epss: c.epss as number, kev: c.kev === true,
      tech: [c.tech, c.version].filter(Boolean).join(' '), grade: c.grade,
    }))

  const sevOrder = [...SEVERITIES, 'unknown']
  const severityGrade = sevOrder.map(sev => ({
    severity: sev[0].toUpperCase() + sev.slice(1),
    ...Object.fromEntries(GRADES.map(g => [g, rows.filter(c => c.severity === sev && c.grade === g).length])),
  }) as { severity: string } & Record<Grade, number>).filter(r => GRADES.some(g => r[g] > 0))

  const techById = new Map(techs.map(t => [t.techNodeId, t]))
  const perTech = new Map<string, { cves: number; kev: number; maxEpss: number | null }>()
  for (const c of core.cves) {
    for (const id of c.techIds) {
      const e = perTech.get(id) ?? { cves: 0, kev: 0, maxEpss: null }
      e.cves++
      if (c.kev === true) e.kev++
      if (c.epss !== null) e.maxEpss = Math.max(e.maxEpss ?? 0, c.epss)
      perTech.set(id, e)
    }
  }
  const techRows = [...perTech.entries()].flatMap(([id, e]) => {
    const t = techById.get(id)
    return t ? [{ techNodeId: id, tech: t.name, version: t.version, cves: e.cves, kev: e.kev, maxEpss: e.maxEpss, hosts: t.hostCount }] : []
  }).sort((a, b) => b.kev - a.kev || b.cves - a.cves || a.tech.localeCompare(b.tech)).slice(0, TECHS_CAP)

  const techIdsOf = new Map(core.cves.map(c => [c.id, c.techIds]))
  const hostAgg = new Map<string, { kev: number; other: number }>()
  for (const c of rows) {
    const carried = techIdsOf.get(c.id) ?? []
    const hosts = new Set(carried.flatMap(id => techById.get(id)?.hosts ?? []))
    for (const h of hosts) {
      const e = hostAgg.get(h) ?? { kev: 0, other: 0 }
      if (c.kev === true) e.kev++
      else e.other++
      hostAgg.set(h, e)
    }
  }
  const hostsTop = [...hostAgg.entries()].map(([host, e]) => ({ host, ...e }))
    .sort((a, b) => b.kev + b.other - a.kev - a.other || b.kev - a.kev || a.host.localeCompare(b.host))
    .slice(0, HOSTS_TOP_CAP)

  const cweAgg = new Map<string, { name: string | null; count: number }>()
  for (const c of rows) {
    if (!c.cwe) continue
    const e = cweAgg.get(c.cwe) ?? { name: c.cweName, count: 0 }
    e.count++
    cweAgg.set(c.cwe, e)
  }
  const cwes = [...cweAgg.entries()].map(([cwe, e]) => ({ cwe, name: e.name, count: e.count }))
    .sort((a, b) => b.count - a.count || a.cwe.localeCompare(b.cwe)).slice(0, CWES_CAP)

  return {
    kpis, evidence, rows: page, next, truncated: core.truncated,
    techs: techList ? techRows : null, ladder, cwes, scatter, severityGrade, hostsTop: techList ? hostsTop : null,
  }
}
