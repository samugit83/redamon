/**
 * GET /api/insights/summary (plan §5.1): the header, brief, cards and Overview
 * rail in one round trip. It never calls the agent, so the portfolio's fan-out
 * never fans into it.
 *
 * Each block is read on its own session and fails on its own: a block that
 * could not be read is `null`, never zeros, and the page says "unknown". The
 * board blocks (sections, tiers, decided-by) are Priority Board data and leave
 * only with triage:read.
 */
import { getGraphSession } from '@/app/api/graph/neo4j'
import prisma from '@/lib/prisma'
import { safeErrorCode } from '@/lib/routeErrors'
import { findLiveTriageRun, latestPublishedRunId } from '@/lib/triageRun'
import { coverageCountsBlock, COVERAGE_MODULES, COVERAGE_STATUSES } from '@/lib/coverageStamps'
import { parseCoverageGaps } from '@/lib/scanCoverage'
import { queryDispositionSummary } from '@/lib/triage/disposition'
import { queryJudgedFindings } from '@/lib/triage/reportable'
import { readsStepContent } from '@/lib/authz/stepContent'
import type { ProjectAccess } from '@/lib/authz/projectAccess'
import {
  agentFindingsCypher, boardGroupingCypher, chainCountCypher, coverageCypher, flowCypher, notCountedCypher, reconGapsCypher,
  toNum, MUTEABLE_FINDING_LABELS, type TenantKeys,
} from './queries'
import { cveKpis, gradedRows, readCveCore, readProofEvidenceCount, type CveCore } from './cves'
import { DISPOSITIONS, FLOW_TARGETS, TIERS, type Disposition, type Tier } from './vocab'
import type { FlowRow, InsightsSummary, ReconGap } from './types'

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Session = any
type Rec = { get: (key: string) => unknown }

/** One block on its own session; null when it cannot be read. */
export async function block<T>(name: string, fn: (s: Session) => Promise<T>): Promise<T | null> {
  let session: Session | null = null
  try {
    session = getGraphSession()
    return await fn(session)
  } catch (e) {
    console.warn(`[insights] ${name} could not be read (${safeErrorCode(e)})`)
    return null
  } finally {
    if (session) await session.close().catch(() => {})
  }
}

const zeros = <K extends string>(keys: readonly K[]) => Object.fromEntries(keys.map(k => [k, 0])) as Record<K, number>

export interface BoardGrouping {
  triaged: boolean
  sections: [number, number, number, number]
  tiers: Record<Tier, number>
  reportableTiers: Record<Tier, number>
  decidedBy: { rules: number; review: number; person: number }
  publicKeys: number
}

export async function readBoardGrouping(session: Session, keys: TenantKeys): Promise<BoardGrouping> {
  const res = await session.run(boardGroupingCypher(), { ...keys })
  const out: BoardGrouping = {
    triaged: false, sections: [0, 0, 0, 0], tiers: zeros(TIERS), reportableTiers: zeros(TIERS),
    decidedBy: { rules: 0, review: 0, person: 0 }, publicKeys: 0,
  }
  for (const r of res.records as Rec[]) {
    const c = toNum(r.get('c'))
    const section = toNum(r.get('section'))
    if (section >= 0 && section <= 3) out.sections[section] += c
    const tier = r.get('tier')
    if (section === 0 && (TIERS as readonly unknown[]).includes(tier)) {
      out.tiers[tier as Tier] += c
      if (r.get('disposition') === 'reportable') out.reportableTiers[tier as Tier] += c
    }
    const decided = r.get('decided')
    if (decided === 'rules' || decided === 'review' || decided === 'person') out.decidedBy[decided] += c
    if (r.get('scored') === true) out.triaged = true
    if (r.get('disposition') === 'info' && r.get('publicKey') === true) out.publicKeys += c
  }
  return out
}

export async function readAgentFindings(session: Session, keys: TenantKeys) {
  const rec = (await session.run(agentFindingsCypher(), { ...keys })).records[0] as Rec | undefined
  return { total: toNum(rec?.get('total')), reportable: toNum(rec?.get('reportable')) }
}

export async function readNotCounted(session: Session, keys: TenantKeys) {
  const rec = (await session.run(notCountedCypher(), { ...keys })).records[0] as Rec | undefined
  return { muted: toNum(rec?.get('muted')), stale: toNum(rec?.get('stale')), leads: toNum(rec?.get('leads')) }
}

/** Every finding once, by label; a label with none is left out, the largest type first. */
export async function readFlow(session: Session, keys: TenantKeys): Promise<FlowRow[]> {
  const res = await session.run(flowCypher(), { ...keys, findingLabels: [...MUTEABLE_FINDING_LABELS] })
  const by = new Map<string, FlowRow>()
  for (const r of res.records as Rec[]) {
    const label = r.get('label')
    const bucket = r.get('bucket')
    if (typeof label !== 'string' || !(FLOW_TARGETS as readonly unknown[]).includes(bucket)) continue
    const row = by.get(label) ?? ({ label, ...zeros(FLOW_TARGETS), total: 0 } as FlowRow)
    const c = toNum(r.get('c'))
    row[bucket as (typeof FLOW_TARGETS)[number]] += c
    row.total += c
    by.set(label, row)
  }
  const order = MUTEABLE_FINDING_LABELS as readonly string[]
  return [...by.values()].filter(r => r.total > 0)
    .sort((a, b) => b.total - a.total || order.indexOf(a.label) - order.indexOf(b.label))
}

export async function readCoverage(session: Session, keys: TenantKeys) {
  const rec = (await session.run(coverageCypher(), { ...keys })).records[0] as Rec | undefined
  const raw: Record<string, Record<string, unknown>> = {}
  for (const m of COVERAGE_MODULES) {
    const counts = Object.fromEntries([...COVERAGE_STATUSES, 'not_scanned'].map(b => [b, toNum(rec?.get(`${m.key}_${b}`))]))
    // A module no BaseURL stamped is not "not scanned": the project predates the stamps or never ran it.
    const recorded = COVERAGE_STATUSES.some(s => counts[s] > 0)
    raw[m.key] = recorded ? { recorded: true, ...counts } : { recorded: false }
  }
  return coverageCountsBlock(raw)
}

const GAP_CAP = 12

export async function readReconGaps(session: Session, keys: TenantKeys) {
  const res = await session.run(reconGapsCypher(), { ...keys })
  if (!res.records.length) return null
  const gaps: ReconGap[] = []
  let skippedHosts = 0
  let nucleiTruncated = false
  for (const r of res.records as Rec[]) {
    skippedHosts += toNum(r.get('skippedHosts'))
    if (r.get('nucleiTruncated') === true) nucleiTruncated = true
    const parsed = parseCoverageGaps(r.get('gaps')) ?? []
    const domain = typeof r.get('domain') === 'string' ? (r.get('domain') as string) : null
    for (const g of parsed) {
      const text = (v: unknown) => (typeof v === 'string' && v ? v.slice(0, 160) : null)
      const hosts = typeof g.hosts === 'number' ? g.hosts : Array.isArray(g.hosts) ? g.hosts.length : null
      gaps.push({ domain, source: g.source, module: text(g.module), reason: text(g.reason), hosts })
    }
  }
  return { gaps: gaps.slice(0, GAP_CAP), skippedHosts, nucleiTruncated }
}

async function readRun(projectId: string) {
  const id = await latestPublishedRunId(projectId)
  if (!id) return null
  const run = await prisma.triageRun.findUnique({
    where: { id },
    select: { id: true, status: true, startedAt: true, finishedAt: true, scoreModelVersion: true },
  })
  return run
    ? {
      id: run.id, status: run.status, startedAt: run.startedAt.toISOString(),
      finishedAt: run.finishedAt?.toISOString() ?? null, scoreModelVersion: run.scoreModelVersion,
    }
    : null
}

async function settle<T>(name: string, p: Promise<T>): Promise<T | null> {
  try {
    return await p
  } catch (e) {
    console.warn(`[insights] ${name} could not be read (${safeErrorCode(e)})`)
    return null
  }
}

export interface SummaryOptions {
  boardRead: boolean
  access: Pick<ProjectAccess, 'level' | 'toggles'>
  /** Reads the CVE core in place of readCveCore: the route's memo, shared with /api/insights/cves. */
  cveCore?: (session: Session, keys: TenantKeys) => Promise<CveCore>
}

export async function readSummary(keys: TenantKeys, opts: SummaryOptions): Promise<InsightsSummary> {
  const [run, live, disp, judged, grouping, notCounted, flow, cve, coverage, reconGaps, chains, agentFindings] = await Promise.all([
    settle('run', readRun(keys.pid)),
    settle('live run', findLiveTriageRun(keys.pid)),
    block('disposition', s => queryDispositionSummary(s, keys.pid, keys.uid)),
    block('judged findings', s => queryJudgedFindings(s, keys.pid, keys.uid)),
    block('board grouping', s => readBoardGrouping(s, keys)),
    block('not counted', s => readNotCounted(s, keys)),
    block('flow', s => readFlow(s, keys)),
    block('cve signals', async s => {
      const core = await (opts.cveCore ?? readCveCore)(s, keys)
      const evidence = await readProofEvidenceCount(s, keys)
      // The grade and intel counts need no host join.
      return { kpis: cveKpis(gradedRows(core, [])), evidence }
    }),
    block('coverage', s => readCoverage(s, keys)),
    block('recon gaps', s => readReconGaps(s, keys)),
    block('chains', async s => toNum((await s.run(chainCountCypher(), { ...keys })).records[0]?.get('chains'))),
    block('agent findings', s => readAgentFindings(s, keys)),
  ])

  const disposition = disp
    ? (Object.fromEntries(DISPOSITIONS.map(d => [d, disp[d]])) as Record<Disposition, number>)
    : null
  const total = disposition ? DISPOSITIONS.reduce((n, d) => n + disposition[d], 0) : null
  const board = opts.boardRead && grouping

  return {
    run: run ?? null,
    liveRun: live ? {
      status: live.status, phase: live.phase ?? null, progress: live.progress ?? null,
      startedAt: live.startedAt.toISOString(),
    } : null,
    triaged: grouping ? grouping.triaged : null,
    total,
    disposition,
    blockers: disp ? disp.blockers : null,
    judged,
    infoSplit: grouping ? { publicKeys: grouping.publicKeys } : null,
    sections: board ? grouping.sections : null,
    tiers: board ? grouping.tiers : null,
    reportableTiers: grouping ? grouping.reportableTiers : null,
    decidedBy: board ? grouping.decidedBy : null,
    leadsPending: notCounted ? notCounted.leads : null,
    stale: notCounted ? notCounted.stale : null,
    muted: notCounted ? notCounted.muted : null,
    agentFindings,
    flow,
    cveSignals: cve ? {
      evidence: cve.evidence,
      kev: cve.kpis.kev,
      epss50: cve.kpis.epss50,
      corroborated: cve.kpis.corroborated,
      associationOnly: cve.kpis.total - cve.kpis.corroborated,
    } : null,
    coverage,
    reconGaps,
    chains,
    boardRead: opts.boardRead,
    access: { level: (opts.access.level as 'owner' | 'write' | 'read'), raw: readsStepContent(opts.access) },
  }
}
