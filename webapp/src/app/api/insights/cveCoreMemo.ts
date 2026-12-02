/**
 * One `readCveCore` for /api/insights/summary and /api/insights/cves (INS-2, INS-4): the Insights
 * page asks both on mount, and each CVE search keystroke asks /cves again, and every one of them
 * ran the same three queries and parsed up to 25k records on the request thread.
 *
 * Concurrent asks share one read, and a settled read is served for CVE_CORE_TTL_MS. The key is the
 * project, its owner (the tenant every query binds) and the reader's view class: an answer is never
 * shared between readers whose view of the project differs, even though the core reads nothing a
 * Read share cannot see today. Each route authorizes its reader before it asks.
 *
 * The read opens a session of its own, so a request that joins it never depends on the session of
 * the request that started it. The memo follows the graph cache: a mute, a verdict, a node delete
 * or an activation drops the project's entries (cache.ts `invalidateCache`).
 */
import { flightMemo } from '@/app/api/graph/flightMemo'
import { getGraphSession } from '@/app/api/graph/neo4j'
import { readsStepContent } from '@/lib/authz/stepContent'
import type { ProjectAccess } from '@/lib/authz/projectAccess'
import { readCveCore, type CveCore } from '@/lib/insights/cves'
import type { TenantKeys } from '@/lib/insights/queries'

/** Long enough for the page's mount burst and a search typed into the CVE tab. */
export const CVE_CORE_TTL_MS = 10_000

/** A core holds up to 5,000 CVEs and 20,000 citations: a handful of projects at most. */
const MAX_ENTRIES = 8

const memo = flightMemo<CveCore>({ name: 'insights.cveCore', ttlMs: CVE_CORE_TTL_MS, maxEntries: MAX_ENTRIES, followsGraph: true })

type ViewAccess = Pick<ProjectAccess, 'level' | 'toggles'>

export function cveCoreKey(keys: TenantKeys, access: ViewAccess): string {
  return JSON.stringify([keys.pid, keys.uid, readsStepContent(access) ? 'raw' : 'read'])
}

/** The project's CVE core as `access` reads it, shared with every reader of the same view. */
export function sharedCveCore(keys: TenantKeys, access: ViewAccess): Promise<CveCore> {
  return memo.run(keys.pid, cveCoreKey(keys, access), async () => {
    const session = getGraphSession()
    try {
      return await readCveCore(session, keys)
    } finally {
      await session.close()
    }
  })
}

/** Test hook: drop every entry. */
export function clearCveCoreMemo(): void {
  memo.clear()
}
