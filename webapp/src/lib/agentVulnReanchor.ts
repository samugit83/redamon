/**
 * Re-attach a project's agent findings after the webapp rebuilt its recon graph.
 *
 * A version activation deletes every recon node and restores the version's; an
 * import restores a whole project. The agent's findings (`Vulnerability
 * {source: 'agent'}`) hang off those nodes, so both call the agent's master-key
 * `POST /graph/agent-vulnerabilities/reanchor` afterwards (plan §4.4), where the
 * Cypher lives once, beside the recon and triage re-anchors.
 *
 * Never throws and has a deadline: the rebuild already committed, so a failure
 * or a timeout is a `reanchor_failed` warning, never a failed activation or
 * import. The findings are kept either way, and the next recon run or triage
 * start re-attaches them.
 *
 * Server-side only.
 */
import { agentFetch } from '@/lib/agentFetch'
import { safeErrorCode } from '@/lib/routeErrors'

/**
 * A re-anchor after a full rebuild costs ~13.5 ms per agent finding (measured on
 * Neo4j), so this covers ~8,900 of them, well past any project's agent findings.
 * Running out is not lost work: the agent finishes the re-anchor after the caller
 * stops waiting (its pages commit one by one); only the answer is missed, and the
 * caller reports a warning it cannot rule out.
 */
export const REANCHOR_TIMEOUT_MS = 120_000

export const REANCHOR_FAILED = 'reanchor_failed'

export const REANCHOR_FAILED_WARNING =
  "The RedAmon agent's findings could not be re-attached to the restored graph (reanchor_failed). " +
  'They are kept; the next recon run or triage run re-attaches them.'

export type ReanchorOutcome =
  | { ok: true; selected: number; unanchored: number }
  | { ok: false; code: string }

const count = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) ? value : 0)

/**
 * `ownerId` is the project's owner, the graph tenant every node carries; never
 * the person acting, whose id would select another (empty) graph. `timeoutMs`
 * shortens the wait for a caller a person is waiting on; the agent finishes the
 * re-anchor regardless, and a timeout is the same `reanchor_failed` outcome.
 */
export async function reanchorAgentVulnerabilities(
  projectId: string, ownerId: string, timeoutMs: number = REANCHOR_TIMEOUT_MS,
): Promise<ReanchorOutcome> {
  let res: Response
  try {
    res = await agentFetch('/graph/agent-vulnerabilities/reanchor', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ project_id: projectId, user_id: ownerId }),
    }, { timeoutMs })
  } catch (err) {
    // agentFetch wraps the transport error; its own carries the errno or the abort.
    const cause = safeErrorCode((err as { cause_?: unknown })?.cause_ ?? err)
    const code = /timeout|timedout|abort/i.test(cause) ? 'timeout' : cause
    console.warn(`[agent-vuln] ${REANCHOR_FAILED} project=${projectId}: ${code}`)
    return { ok: false, code }
  }
  const body = await res.json().catch(() => null) as Record<string, unknown> | null
  if (!res.ok || body?.ok !== true) {
    const code = typeof body?.code === 'string' ? body.code : `http_${res.status}`
    console.warn(`[agent-vuln] ${REANCHOR_FAILED} project=${projectId}: ${code}`)
    return { ok: false, code }
  }
  const unanchored = count(body.unanchored)
  if (unanchored > 0) {
    console.warn(`[agent-vuln] reanchor project=${projectId}: ${unanchored} agent findings have no recon node to hang off`)
  }
  return { ok: true, selected: count(body.selected), unanchored }
}
