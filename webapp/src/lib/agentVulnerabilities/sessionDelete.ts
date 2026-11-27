/**
 * The agent vulnerabilities a chat session evidences, and what deleting the session does to them.
 *
 * An agent vulnerability (`Vulnerability {source: 'agent'}`) outlives the session that found it: its
 * proof and score are on the node, and `(ChainFinding)-[:EVIDENCES]->(v)` is the only link back to the
 * chat. Deleting a session therefore keeps them by default. "Also delete" removes only the ones this
 * session alone evidences and that no person touched; a person's decision is never deleted with a chat:
 *
 *   shared     another chain's ChainFinding also evidences it: kept;
 *   protected  only this chain evidences it, but a person muted it (a mute rule's is not a decision),
 *              recorded a verdict on it, or a live fix item names it: kept;
 *   deletable  the rest.
 *
 * Every pattern keys on the project's owner, the graph tenant, whoever ran the chat.
 */
import type { ManagedTransaction, Session, Transaction } from 'neo4j-driver'
import prisma from '@/lib/prisma'
import type { AgentVulnerabilityPreview } from './types'

export type { AgentVulnerabilityMode, AgentVulnerabilityPreview, DeletableAgentVulnerability } from './types'

/** One session's chain in the owner's graph: `chainId` is the conversation's session id. */
export interface SessionGraphKey {
  chainId: string
  /** The project's owner (the graph tenant), never the person deleting. */
  userId: string
  projectId: string
}

export interface SessionGraphDeleteOutcome {
  deleted: string[]
  keptShared: string[]
  keptProtected: string[]
}

export const PREVIEW_ROW_CAP = 50

/**
 * A lock wait longer than this fails the delete instead of holding the request: the chain lock is
 * held by a promotion for a few key seeks, so a minute means something is stuck, and the person gets
 * an error to retry with nothing deleted.
 */
export const DELETE_TX_TIMEOUT_MS = 60_000

/** The chain-node delete every session delete runs, in both modes. */
export const CHAIN_DELETE_QUERY = `MATCH (n)
WHERE n.chain_id = $chainId
  AND n.user_id = $userId
  AND n.project_id = $projectId
  AND (n:AttackChain OR n:ChainStep OR n:ChainFinding OR n:ChainDecision OR n:ChainFailure)
DETACH DELETE n`

const EVIDENCED_BY_SESSION = `(:ChainFinding {chain_id: $chainId, user_id: $userId, project_id: $projectId})
      -[:EVIDENCES]->(v:Vulnerability {source: 'agent', user_id: $userId, project_id: $projectId})`

export const IS_SHARED = `EXISTS {
  MATCH (o:ChainFinding {user_id: $userId, project_id: $projectId})-[:EVIDENCES]->(v)
  WHERE o.chain_id <> $chainId
}`

// The stale-finding prune's "a person touched it" (base_mixin.prune_unseen_findings), plus a live fix
// item, which would be orphaned. Each arm is coalesced: on an untouched node `v.triage_source = 'human'`
// is null, `false OR null` is null, and a null verdict would put the node in neither the kept nor the
// deleted list.
export const IS_PROTECTED = `(
  (v:Muted AND NOT coalesce(v.muted_by, '') STARTS WITH 'rule:')
  OR coalesce(v.triage_source, '') = 'human'
  OR coalesce(v.id IN $fixItemFindingIds, false)
)`

const SEVERITY_RANK = `CASE toLower(toString(coalesce(v.severity, '')))
  WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`

export const CHAIN_COUNTS_QUERY = `OPTIONAL MATCH (s:ChainStep {chain_id: $chainId, user_id: $userId, project_id: $projectId})
WITH count(s) AS steps
OPTIONAL MATCH (f:ChainFinding {chain_id: $chainId, user_id: $userId, project_id: $projectId})
RETURN steps, count(f) AS findings`

export const PREVIEW_QUERY = `MATCH ${EVIDENCED_BY_SESSION}
WITH DISTINCT v
WITH v, ${IS_SHARED} AS isShared, ${IS_PROTECTED} AS isProtected
ORDER BY ${SEVERITY_RANK}, v.name, v.id
WITH count(v) AS total,
     count(CASE WHEN isShared THEN 1 END) AS shared,
     count(CASE WHEN NOT isShared AND isProtected THEN 1 END) AS protected,
     collect(CASE WHEN NOT isShared AND NOT isProtected
                  THEN {id: v.id, name: v.name, severity: v.severity, host: v.host} END) AS deletable
RETURN total, shared, protected, size(deletable) AS deletableCount, deletable[0..$rowCap] AS rows`

/**
 * Statement 1, taken before anything is read. The agent's promotion locks the same AttackChain first
 * (graph_db/agent_vulnerability.py GUARD_QUERY), so it either commits before this transaction reads
 * its EVIDENCES edge, or finds no ChainFinding once this one commits and writes nothing.
 */
export const LOCK_CHAIN_QUERY = `MATCH (ac:AttackChain {chain_id: $chainId, user_id: $userId, project_id: $projectId})
SET ac._agent_lock = true REMOVE ac._agent_lock`

/**
 * Statement 2. Each node's write lock is taken before `shared` and `protected` are read, so a verdict,
 * a mute or another session's promotion that commits first is seen and keeps the node, and one that
 * starts later waits and then matches nothing.
 */
export const DECIDE_AND_DELETE_QUERY = `MATCH ${EVIDENCED_BY_SESSION}
WITH DISTINCT v
SET v._prune_lock = true REMOVE v._prune_lock
WITH v, ${IS_SHARED} AS isShared, ${IS_PROTECTED} AS isProtected
WITH collect(CASE WHEN isShared THEN v.id END) AS keptShared,
     collect(CASE WHEN NOT isShared AND isProtected THEN v.id END) AS keptProtected,
     collect(CASE WHEN NOT isShared AND NOT isProtected THEN v END) AS doomed
WITH keptShared, keptProtected, doomed, [x IN doomed | x.id] AS deleted
FOREACH (x IN doomed | DETACH DELETE x)
RETURN keptShared, keptProtected, deleted`

function toNumber(value: unknown): number {
  if (typeof value === 'number') return value
  if (value && typeof value === 'object' && 'toNumber' in value && typeof value.toNumber === 'function') {
    return value.toNumber()
  }
  return Number(value) || 0
}

const textOrNull = (value: unknown): string | null => (typeof value === 'string' && value ? value : null)

function ids(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((id): id is string => typeof id === 'string') : []
}

/**
 * The finding ids every fix item that is not dismissed names: deleting one would orphan its item. Read
 * from Postgres before the graph transaction opens, so a fix item created in between is not seen.
 */
export async function liveFixItemFindingIds(projectId: string): Promise<string[]> {
  const rows = await prisma.remediation.findMany({
    where: { projectId, status: { not: 'dismissed' } },
    select: { findingIds: true },
  })
  return [...new Set(rows.flatMap(r => r.findingIds ?? []))]
}

/** What the keep-or-delete modal shows: read only, in a read-only session. */
export async function previewSessionAgentVulnerabilities(
  session: Session,
  key: SessionGraphKey,
  fixItemFindingIds: string[],
): Promise<AgentVulnerabilityPreview> {
  const counts = (await session.run(CHAIN_COUNTS_QUERY, { ...key })).records[0]
  const rec = (await session.run(PREVIEW_QUERY, { ...key, fixItemFindingIds, rowCap: PREVIEW_ROW_CAP })).records[0]
  const total = toNumber(rec?.get('total'))
  const shared = toNumber(rec?.get('shared'))
  const protectedCount = toNumber(rec?.get('protected'))
  const rawRows = (rec?.get('rows') ?? []) as Array<Record<string, unknown>>
  return {
    chain: { steps: toNumber(counts?.get('steps')), findings: toNumber(counts?.get('findings')) },
    agentVulnerabilities: {
      total,
      exclusive: total - shared,
      shared,
      protected: protectedCount,
      deletable: toNumber(rec?.get('deletableCount')),
      rows: rawRows.map(r => ({
        id: String(r.id),
        name: textOrNull(r.name),
        severity: textOrNull(r.severity),
        host: textOrNull(r.host),
      })),
    },
  }
}

/** Lock the chain, decide and delete the vulnerabilities, delete the chain nodes. */
async function deleteInTransaction(
  tx: Pick<ManagedTransaction, 'run'>,
  key: SessionGraphKey,
  fixItemFindingIds: string[],
): Promise<SessionGraphDeleteOutcome> {
  await tx.run(LOCK_CHAIN_QUERY, { ...key })
  const decided = (await tx.run(DECIDE_AND_DELETE_QUERY, { ...key, fixItemFindingIds })).records[0]
  await tx.run(CHAIN_DELETE_QUERY, { ...key })
  return {
    deleted: ids(decided?.get('deleted')),
    keptShared: ids(decided?.get('keptShared')),
    keptProtected: ids(decided?.get('keptProtected')),
  }
}

/**
 * The session's graph delete in `delete` mode, in one write transaction: a promotion still queued on
 * the agent's writer lands before it or not at all, and a failure deletes nothing, so no chain is left
 * without its conversation and no vulnerability is lost without the chain.
 *
 * `beforeCommit` runs once the decision is made and before the graph commits (the audit row of what is
 * deleted): if it throws, the transaction rolls back and nothing is deleted. An explicit transaction,
 * not a retried one (`executeWrite`), so `beforeCommit` never runs twice for one delete. A second
 * delete of the same session waits on the chain lock and then finds nothing to delete.
 */
export async function deleteSessionGraphWithAgentVulnerabilities(
  session: Session,
  key: SessionGraphKey,
  fixItemFindingIds: string[],
  beforeCommit?: (outcome: SessionGraphDeleteOutcome) => Promise<void>,
): Promise<SessionGraphDeleteOutcome> {
  const tx: Transaction = session.beginTransaction({ timeout: DELETE_TX_TIMEOUT_MS })
  try {
    const outcome = await deleteInTransaction(tx, key, fixItemFindingIds)
    await beforeCommit?.(outcome)
    await tx.commit()
    return outcome
  } catch (err) {
    // A commit that failed has closed the transaction already: there is nothing left to roll back.
    if (tx.isOpen()) await tx.rollback().catch(() => {})
    throw err
  }
}
