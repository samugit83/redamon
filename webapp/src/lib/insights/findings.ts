/**
 * GET /api/insights/findings (plan §5.6): the Findings tab's chart series,
 * pre-aggregated over the counted set. The worklist itself stays on
 * /api/triage/findings. Board data: the route asks triage:read too.
 *
 * Each block is read on its own and is `null` when it cannot be read.
 */
import { int } from 'neo4j-driver'
import { parseFactors } from '@/lib/triage/layers'
import { queryDispositionSummary } from '@/lib/triage/disposition'
import { queryJudgedFindings } from '@/lib/triage/reportable'
import {
  findingsFacetsCypher, fixGroupsCypher, histogramCypher, openHostsCypher, scatterCypher, secretValidationCypher,
  toNum, type TenantKeys,
} from './queries'
import { block } from './summary'
import { DISPOSITIONS, SECRET_BUCKETS, TIERS, secretBucket, type Disposition, type SecretBucket, type Tier } from './vocab'
import type { FindingsCharts, LabelDispRow, SecretRow, SourceDispRow, TierDispRow } from './types'

export const SCATTER_CAP = 400
export const SOURCES_CAP = 9
export const FIXES_CAP = 8
export const HOSTS_CAP = 10
export const BLOCKERS_CAP = 7
export const GROUP_CAP = 5000

type Rec = { get: (key: string) => unknown }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Session = any

const zeroDisp = (): Record<Disposition, number> => ({ reportable: 0, candidate: 0, info: 0, excluded: 0 })
const isDisp = (v: unknown): v is Disposition => (DISPOSITIONS as readonly unknown[]).includes(v)
const dispTotal = (r: Record<Disposition, number>) => DISPOSITIONS.reduce((n, d) => n + r[d], 0)

export interface Facets {
  ranked: number
  tierDisp: TierDispRow[]
  byLabel: LabelDispRow[]
  sources: SourceDispRow[]
  decidedBy: { rules: number; review: number; person: number }
  ai: { real: number; doubtful: number; unclear: number; false_positive: number }
}

export async function readFacets(session: Session, keys: TenantKeys): Promise<Facets> {
  const res = await session.run(findingsFacetsCypher(), { ...keys })
  const tiers = new Map<Tier, Record<Disposition, number>>(TIERS.map(t => [t, zeroDisp()]))
  const labels = new Map<string, Record<Disposition, number>>()
  const sources = new Map<string, Record<Disposition, number>>()
  const decidedBy = { rules: 0, review: 0, person: 0 }
  const ai = { real: 0, doubtful: 0, unclear: 0, false_positive: 0 }
  let ranked = 0
  for (const r of res.records as Rec[]) {
    const c = toNum(r.get('c'))
    const d = r.get('disposition')
    if (!isDisp(d)) continue
    if (toNum(r.get('section')) === 0) {
      ranked += c
      const t = r.get('tier')
      if ((TIERS as readonly unknown[]).includes(t)) tiers.get(t as Tier)![d] += c
    }
    const label = String(r.get('label') ?? '')
    if (label) {
      const e = labels.get(label) ?? zeroDisp()
      e[d] += c
      labels.set(label, e)
    }
    const source = String(r.get('source') || '(no source)')
    const se = sources.get(source) ?? zeroDisp()
    se[d] += c
    sources.set(source, se)
    const decided = r.get('decided')
    if (decided === 'rules' || decided === 'review' || decided === 'person') decidedBy[decided] += c
    const verdict = r.get('verdict')
    if (verdict === 'real' || verdict === 'doubtful' || verdict === 'unclear' || verdict === 'false_positive') ai[verdict] += c
  }
  return {
    ranked,
    tierDisp: TIERS.map(t => ({ tier: t, ...tiers.get(t)! })),
    byLabel: [...labels.entries()].map(([label, e]) => ({ label, ...e }))
      .filter(r => dispTotal(r) > 0).sort((a, b) => dispTotal(b) - dispTotal(a) || a.label.localeCompare(b.label)),
    sources: [...sources.entries()].map(([source, e]) => ({ source, ...e }))
      .sort((a, b) => dispTotal(b) - dispTotal(a) || a.source.localeCompare(b.source)).slice(0, SOURCES_CAP),
    decidedBy,
    ai,
  }
}

export async function readScatter(session: Session, keys: TenantKeys): Promise<NonNullable<FindingsCharts['scatter']>> {
  const res = await session.run(scatterCypher(), { ...keys, scatterCap: int(SCATTER_CAP) })
  return (res.records as Rec[]).flatMap(r => {
    const f = parseFactors(r.get('factors'))
    const tier = r.get('tier')
    const L = f?.L?.value
    const I = f?.I?.value
    const R = f?.R?.value
    if (typeof L !== 'number' || typeof I !== 'number' || typeof R !== 'number') return []
    if (!(TIERS as readonly unknown[]).includes(tier)) return []
    return [{
      id: String(r.get('id') ?? ''), label: String(r.get('label') ?? ''), nodeId: String(r.get('nodeId') ?? ''),
      L, I, R, tier: tier as Tier, name: String(r.get('name') ?? ''), host: String(r.get('host') ?? ''),
      score: Number(r.get('score')) || 0,
    }]
  }).sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
}

export async function readHistogram(session: Session, keys: TenantKeys): Promise<NonNullable<FindingsCharts['hist']>> {
  const res = await session.run(histogramCypher(), { ...keys })
  const bins = Array.from({ length: 20 }, (_, i) => ({ lo: i * 5, count: 0 }))
  for (const r of res.records as Rec[]) {
    const b = Math.max(0, Math.min(19, toNum(r.get('bin'))))
    bins[b].count += toNum(r.get('c'))
  }
  return bins
}

export async function readSecrets(session: Session, keys: TenantKeys): Promise<SecretRow[]> {
  const res = await session.run(secretValidationCypher(), { ...keys })
  const rows = new Map<string, SecretRow>(['Secret', 'MultiscannerFinding'].map(l => [l, {
    label: l, ...(Object.fromEntries(SECRET_BUCKETS.map(b => [b, 0])) as Record<SecretBucket, number>),
  }]))
  for (const r of res.records as Rec[]) {
    const label = String(r.get('label') ?? '')
    const row = rows.get(label)
    if (!row) continue
    const bucket = secretBucket(label, String(r.get('status') ?? ''), r.get('checkedAt') === true ? 'set' : null, r.get('info'))
    if (bucket) row[bucket] += toNum(r.get('c'))
  }
  return [...rows.values()]
}

export async function readFixes(session: Session, keys: TenantKeys): Promise<NonNullable<FindingsCharts['fixes']>> {
  const res = await session.run(fixGroupsCypher(), { ...keys, groupCap: int(GROUP_CAP) })
  interface G { key: string; fix: string | null; best: string; bestLabel: string; bestScore: number; hosts: Set<string>; d: Record<Disposition, number> }
  const by = new Map<string, G>()
  for (const r of res.records as Rec[]) {
    const key = String(r.get('key') ?? '')
    const d = r.get('disposition')
    if (!key || !isDisp(d) || d === 'excluded') continue
    const g = by.get(key) ?? { key, fix: null, best: '', bestLabel: '', bestScore: -1, hosts: new Set<string>(), d: zeroDisp() }
    g.d[d] += toNum(r.get('c'))
    const fix = r.get('fix')
    if (!g.fix && typeof fix === 'string' && fix) g.fix = fix
    const score = Number(r.get('bestScore')) || 0
    if (score > g.bestScore) { g.bestScore = score; g.best = String(r.get('bestId') ?? ''); g.bestLabel = String(r.get('bestLabel') ?? '') }
    for (const h of (r.get('hosts') as unknown[]) ?? []) if (typeof h === 'string' && h) g.hosts.add(h)
    by.set(key, g)
  }
  return [...by.values()].map(g => ({
    key: g.key, fix: g.fix, best: g.best, bestLabel: g.bestLabel, hosts: g.hosts.size,
    reportable: g.d.reportable, candidate: g.d.candidate, info: g.d.info,
    total: g.d.reportable + g.d.candidate + g.d.info,
  })).sort((a, b) => b.total - a.total || b.reportable - a.reportable || a.key.localeCompare(b.key)).slice(0, FIXES_CAP)
}

export async function readOpenHosts(session: Session, keys: TenantKeys): Promise<NonNullable<FindingsCharts['hosts']>> {
  const res = await session.run(openHostsCypher(), { ...keys })
  const by = new Map<string, { host: string; reportable: number; candidate: number; info: number; total: number }>()
  for (const r of res.records as Rec[]) {
    const d = r.get('disposition')
    if (d !== 'reportable' && d !== 'candidate' && d !== 'info') continue
    const host = String(r.get('host') ?? '')
    const e = by.get(host) ?? { host, reportable: 0, candidate: 0, info: 0, total: 0 }
    const c = toNum(r.get('c'))
    e[d] += c
    e.total += c
    by.set(host, e)
  }
  return [...by.values()].sort((a, b) => b.total - a.total || a.host.localeCompare(b.host)).slice(0, HOSTS_CAP)
}

export async function readFindingsCharts(keys: TenantKeys): Promise<FindingsCharts> {
  const [facets, disp, judged, scatter, hist, secretRows, fixes, hosts] = await Promise.all([
    block('finding facets', s => readFacets(s, keys)),
    block('blockers', s => queryDispositionSummary(s, keys.pid, keys.uid)),
    block('judged findings', s => queryJudgedFindings(s, keys.pid, keys.uid)),
    block('scatter', s => readScatter(s, keys)),
    block('histogram', s => readHistogram(s, keys)),
    block('secrets', s => readSecrets(s, keys)),
    block('fix groups', s => readFixes(s, keys)),
    block('open hosts', s => readOpenHosts(s, keys)),
  ])
  return {
    ranked: facets?.ranked ?? null,
    tierDisp: facets?.tierDisp ?? null,
    blockers: disp ? disp.blockers.slice(0, BLOCKERS_CAP) : null,
    decidedBy: facets?.decidedBy ?? null,
    ai: facets?.ai ?? null,
    aiFlagged: judged ? judged.aiFlagged : null,
    scatter,
    hist,
    byLabel: facets?.byLabel ?? null,
    sources: facets?.sources ?? null,
    secretRows,
    fixes,
    hosts,
  }
}
