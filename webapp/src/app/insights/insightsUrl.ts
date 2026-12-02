/**
 * Insights' URL state (plan §5.7): every view, filter, open finding and the
 * portfolio scope is in the address, so a link reproduces the page.
 *
 *   ?project=&view=&disp=&tier=&label=&source=&found=&decided=&host=&blocker=&q=&page=&mode=groups&leads=1&finding=
 *   ?scope=portfolio&projects=a,b
 *
 * Parsing validates every enum: an unknown value is dropped, never passed on as
 * a filter that matches nothing. An old `?view=charts` link (the previous page
 * had a Charts tab) lands on the Overview.
 */
import { DISPOSITIONS, type Disposition } from '@/lib/triage/disposition'
import { DECIDED_BY, FINDING_LABELS, FOUND_BY, TIERS, type DecidedBy, type FoundBy, type Tier } from '@/lib/insights/vocab'

export const VIEWS = ['overview', 'findings', 'cves', 'surface', 'chains'] as const
export type View = (typeof VIEWS)[number]

export interface InsightsState {
  project: string | null
  view: View
  disp: Disposition | null
  tier: Tier | null
  label: string | null
  source: string | null
  /** The RedAmon agent's own findings, or every scanner's (the board's "Found by"). */
  found: FoundBy | null
  decided: DecidedBy | null
  host: string | null
  blocker: string | null
  q: string | null
  page: number
  mode: 'groups' | null
  leads: boolean
  finding: string | null
  portfolio: boolean
  /** Portfolio: the project ids the link names; intersected with the visible list before any read. */
  projects: string[] | null
}

/** The filters a chart click or a card replaces as one set. */
export const FILTER_KEYS = ['disp', 'tier', 'label', 'source', 'found', 'decided', 'host', 'blocker', 'q'] as const

const MAX_TEXT = 200

function oneOf<T extends string>(value: string | null, allowed: readonly T[]): T | null {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : null
}

function text(value: string | null): string | null {
  if (value === null) return null
  const t = value.trim()
  return t ? t.slice(0, MAX_TEXT) : null
}

/** What the address keeps of a typed value ('' for none), so a search box writes only what would change it. */
export function urlText(value: string): string {
  return text(value) ?? ''
}

export function parseInsightsUrl(params: URLSearchParams): InsightsState {
  const page = Number.parseInt(params.get('page') ?? '', 10)
  const projects = params.get('projects')
  return {
    project: text(params.get('project')),
    view: oneOf(params.get('view'), VIEWS) ?? 'overview',
    disp: oneOf(params.get('disp'), DISPOSITIONS),
    tier: oneOf(params.get('tier'), TIERS),
    label: oneOf(params.get('label'), FINDING_LABELS),
    source: text(params.get('source')),
    found: oneOf(params.get('found'), FOUND_BY),
    decided: oneOf(params.get('decided'), DECIDED_BY),
    host: text(params.get('host')),
    blocker: text(params.get('blocker')),
    q: text(params.get('q')),
    page: Number.isFinite(page) && page > 0 ? page : 1,
    mode: params.get('mode') === 'groups' ? 'groups' : null,
    leads: params.get('leads') === '1',
    finding: text(params.get('finding')),
    portfolio: params.get('scope') === 'portfolio',
    projects: projects
      ? [...new Set(projects.split(',').map(s => s.trim()).filter(Boolean))].slice(0, 200)
      : null,
  }
}

export type StatePatch = Partial<Omit<InsightsState, 'page'>> & { page?: number | null }

/** The query string for a state: defaults are left out, so the shortest link reproduces the page. */
export function insightsSearch(state: InsightsState): string {
  const p = new URLSearchParams()
  if (state.portfolio) {
    p.set('scope', 'portfolio')
    if (state.projects?.length) p.set('projects', state.projects.join(','))
    if (state.project) p.set('project', state.project)
    return p.toString()
  }
  if (state.project) p.set('project', state.project)
  if (state.view !== 'overview') p.set('view', state.view)
  for (const key of FILTER_KEYS) {
    const v = state[key]
    if (v) p.set(key, String(v))
  }
  if (state.mode) p.set('mode', state.mode)
  if (state.leads) p.set('leads', '1')
  if (state.page > 1) p.set('page', String(state.page))
  if (state.finding) p.set('finding', state.finding)
  return p.toString()
}

export function applyPatch(state: InsightsState, patch: StatePatch): InsightsState {
  const next = { ...state, ...patch, page: patch.page === null ? 1 : (patch.page ?? state.page) }
  return next as InsightsState
}

export function insightsHref(base: string, state: InsightsState): string {
  const qs = insightsSearch(state)
  return qs ? `${base}?${qs}` : base
}

/** A chart's drill: its own filters replace every other filter, back to page 1, list mode. */
export function drillPatch(filters: Partial<Pick<InsightsState, (typeof FILTER_KEYS)[number] | 'leads'>>): StatePatch {
  const cleared = Object.fromEntries(FILTER_KEYS.map(k => [k, null])) as StatePatch
  return { ...cleared, leads: false, ...filters, page: null, mode: null, finding: null }
}
