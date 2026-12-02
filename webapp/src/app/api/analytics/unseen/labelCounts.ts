/**
 * The label-counted tabs (Node Inspector, All Nodes, JS Recon) in ONE statement.
 *
 * Node Inspector and All Nodes count the same labels against their own watermarks, and JS Recon
 * counts one of those labels. One query per tab walked every label of the project twice; here each
 * label is walked once and every tab's count is a column: `count(CASE WHEN ts > <its watermark>)`,
 * or 0 for a tab that does not cover the label. A tab's count is still the sum of its column over
 * the label branches.
 *
 * The rules of `buildLabelCountQuery` (app/graph/unseen/counts.ts) hold branch for branch: one
 * UNION ALL branch per label (a label scan each, never a label-free `MATCH (n)` over every project),
 * scoped on `project_id`, muted and resolved findings not counted, the four write-time properties
 * coalesced, and a timestamp stored as a string compared as null (not counted, never an error).
 */
import { isSafeLabel } from '@/app/graph/unseen/counts'
import { notMuted } from '@/lib/graphMute'

export interface LabelTab {
  tab: string
  labels: readonly string[]
  /** The tab's watermark, an ISO instant. */
  since: string
}

export interface LabelCountQuery {
  cypher: string
  params: Record<string, string>
  /** The column each tab's count comes back in. */
  columns: Record<string, string>
}

export function buildUnseenLabelQuery(tabs: readonly LabelTab[]): LabelCountQuery | null {
  const counted = tabs.filter(t => t.labels.some(isSafeLabel))
  if (counted.length === 0) return null

  const params: Record<string, string> = {}
  const columns: Record<string, string> = {}
  counted.forEach((t, i) => {
    params[`since${i}`] = t.since
    columns[t.tab] = `c${i}`
  })
  // Rows older than every watermark cannot count for any tab, so they leave before the counts.
  params.floor = counted.map(t => t.since).reduce((a, b) => (Date.parse(b) < Date.parse(a) ? b : a))

  const labels = [...new Set(counted.flatMap(t => t.labels.filter(isSafeLabel)))]
  const branches = labels.map(label => {
    const cols = counted.map((t, i) => (t.labels.includes(label)
      ? `count(CASE WHEN ts > datetime($since${i}) THEN 1 END) AS c${i}`
      : `0 AS c${i}`))
    return [
      `MATCH (n:${label} {project_id: $pid})`,
      `WHERE ${notMuted('n')}`,
      `WITH coalesce(n.updated_at, n.last_seen, n.created_at, n.first_seen) AS ts`,
      `WHERE ts IS NOT NULL AND ts > datetime($floor)`,
      `RETURN ${cols.join(', ')}`,
    ].join('\n')
  })
  return { cypher: branches.join('\nUNION ALL\n'), params, columns }
}

function toNum(val: unknown): number {
  if (val && typeof val === 'object' && 'low' in val) return (val as { low: number }).low
  return typeof val === 'number' ? val : 0
}

type Session = { run: (cypher: string, params: Record<string, unknown>) => Promise<{ records: Array<{ get: (k: string) => unknown }> }> }

/** Each label-counted tab's unseen count, from one statement. */
export async function readLabelCounts(
  session: Session,
  projectId: string,
  tabs: readonly LabelTab[],
): Promise<Record<string, number>> {
  const query = buildUnseenLabelQuery(tabs)
  if (!query) return {}
  const result = await session.run(query.cypher, { pid: projectId, ...query.params })
  const counts: Record<string, number> = {}
  for (const [tab, column] of Object.entries(query.columns)) {
    counts[tab] = result.records.reduce((sum, r) => sum + toNum(r.get(column)), 0)
  }
  return counts
}
