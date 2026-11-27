/**
 * GET /api/internal/logs/policies[?projectIds=a,b]: each project's logging policy, its 30 logging
 * columns (LOGS_MANAGEMENT §7.1, §8.1). The orchestrator reads it when it starts tracking a scan
 * (the group's switch and level) and before each retention sweep (no ids: every project).
 *
 * Answer `{projects: {<projectId>: {exists: true, <the 30 columns>}}}`; an id asked for that names
 * no project answers `{exists: false}` and nothing else. A stored value outside its registry domain
 * is never answered: a switch that is not a boolean and a level outside the set read as the default,
 * a retention is clamped into its bounds (keeping more of what was set than the default would) and
 * reads as the default when it is not a number. The orchestrator validates the answer again.
 *
 * It reveals project ids and their logging settings, so only the internal key gets in, never the
 * scanner key a scan container holds (isInternalRequest checks the master key alone).
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { isInternalRequest } from '@/lib/session'
import { internalError } from '@/lib/routeErrors'
import { field } from '@/lib/reconSettings/registry'

export const runtime = 'nodejs'

const MAX_IDS = 500
const MAX_ID_LENGTH = 200

// Every column named, so the read can never return another column of the row (the owner's
// secrets among them). The test pins this list to the registry's `group: logging`.
const POLICY_SELECT = {
  id: true,
  logReconEnabled: true, logReconLevel: true, logReconRetentionDays: true,
  logPartialReconEnabled: true, logPartialReconLevel: true, logPartialReconRetentionDays: true,
  logGvmEnabled: true, logGvmLevel: true, logGvmRetentionDays: true,
  logGithubHuntEnabled: true, logGithubHuntLevel: true, logGithubHuntRetentionDays: true,
  logTrufflehogEnabled: true, logTrufflehogLevel: true, logTrufflehogRetentionDays: true,
  logSupplyChainEnabled: true, logSupplyChainLevel: true, logSupplyChainRetentionDays: true,
  logAiAttackEnabled: true, logAiAttackLevel: true, logAiAttackRetentionDays: true,
  logAgentEnabled: true, logAgentLevel: true, logAgentRetentionDays: true,
  logTriageEnabled: true, logTriageLevel: true, logTriageRetentionDays: true,
  logCodefixEnabled: true, logCodefixLevel: true, logCodefixRetentionDays: true,
} as const

const POLICY_KEYS = Object.keys(POLICY_SELECT).filter((k) => k !== 'id')

/**
 * The ids asked for, or null for every project; undefined when the query is not one this route
 * answers. An unknown parameter is refused rather than ignored: a misspelt `projectIds` would
 * otherwise answer every project in place of the few asked for.
 */
function parseIds(params: URLSearchParams): string[] | null | undefined {
  if ([...params.keys()].some((k) => k !== 'projectIds')) return undefined
  const raw = params.getAll('projectIds')
  if (raw.length === 0) return null
  const ids = raw.flatMap((v) => v.split(','))
  if (ids.length > MAX_IDS || !ids.every((id) => id.length >= 1 && id.length <= MAX_ID_LENGTH)) return undefined
  return [...new Set(ids)]
}

/** A stored value as its readers take it: inside the registry domain, else the column default. */
function inDomain(key: string, value: unknown): unknown {
  const spec = field(key)
  if (!spec) throw new Error(`${key} is not a registry column`)
  if (spec.type === 'boolean') return typeof value === 'boolean' ? value : spec.default
  if (spec.values) return typeof value === 'string' && spec.values.includes(value) ? value : spec.default
  if (typeof value !== 'number' || !Number.isFinite(value) || !spec.bounds) return spec.default
  return Math.min(spec.bounds.max, Math.max(spec.bounds.min, Math.trunc(value)))
}

export async function GET(request: NextRequest) {
  if (!isInternalRequest(request)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }
  try {
    const ids = parseIds(request.nextUrl.searchParams)
    if (ids === undefined) {
      return NextResponse.json({ error: 'Not a logging policy query', code: 'invalid_policy_query' }, { status: 400 })
    }
    const rows = await prisma.project.findMany({
      ...(ids ? { where: { id: { in: ids } } } : {}),
      select: POLICY_SELECT,
    }) as Array<Record<string, unknown> & { id: string }>
    const policies = new Map(rows.map((row) => [
      row.id,
      { exists: true, ...Object.fromEntries(POLICY_KEYS.map((key) => [key, inDomain(key, row[key])])) },
    ]))
    // fromEntries, never assignment: an id such as `__proto__` stays a key of the answer.
    const asked = ids ?? [...policies.keys()]
    return NextResponse.json({
      projects: Object.fromEntries(asked.map((id) => [id, policies.get(id) ?? { exists: false }])),
    })
  } catch (error) {
    return internalError(error, 'Could not read the logging policies')
  }
}
