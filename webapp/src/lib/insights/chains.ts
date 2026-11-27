/**
 * GET /api/insights/chains (plan §5.5): the agent's attack chains.
 *
 * Structure (status, path type, phases, counts, tool success, daily activity)
 * is readable at R. Step content is raw data: every chain node this route
 * returns is serialised as `{ labels, properties }` and run through
 * `stripStepContent(nodes, access)` BEFORE the answer is shaped, so below R*
 * the step output, commands, lessons and final outcome never leave the server.
 * Steps are read the way the report reads them, by `chain_id` within the
 * chain's tenant ordered by iteration: `HAS_STEP` links only the first step.
 */
import { int } from 'neo4j-driver'
import { stripStepContent, readsStepContent, type StepContentNode } from '@/lib/authz/stepContent'
import type { ProjectAccess } from '@/lib/authz/projectAccess'
import {
  chainListCypher, proofChainFinding, standingAgentFinding, tenant, toNum, FINDING_LABEL_EXPR, type TenantKeys,
} from './queries'
import { block } from './summary'
import { PROOF_TYPES } from './vocab'
import type { ChainListRow, ChainStepRow, ChainsAnswer } from './types'

export const CHAIN_CAP = 50
export const STEP_CAP = 200
export const TOOL_CAP = 12
export const FAILURE_CAP = 7
export const ACTIVITY_DAYS = 30

type Rec = { get: (key: string) => unknown }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Session = any
type Access = Pick<ProjectAccess, 'level' | 'toggles'> | null

/** The agent finding a ChainFinding (`cf`, a variable or `var:Label`) is on the board as (`standingAgentFinding`). */
function boardFinding(cf: string, v: string): string {
  return `(${cf})-[:EVIDENCES]->(${v}) WHERE ${standingAgentFinding(v)}`
}

export function chainTableCypher(): string {
  return `MATCH (ac:AttackChain) WHERE ${tenant('ac')}
     OPTIONAL MATCH (st:ChainStep {chain_id: ac.chain_id, user_id: ac.user_id, project_id: $pid})
     OPTIONAL MATCH (st)-[:PRODUCED]->(cf:ChainFinding)
     OPTIONAL MATCH (st)-[:FAILED_WITH]->(fl:ChainFailure)
     OPTIONAL MATCH ${boardFinding('cf', 'bv')}
     RETURN ac.chain_id AS chainId, coalesce(ac.title, ac.chain_id) AS title, ac.status AS status,
            ac.attack_path_type AS pathType, coalesce(ac.phases_reached, []) AS phases,
            toString(ac.updated_at) AS updatedAt,
            count(DISTINCT st) AS steps, count(DISTINCT CASE WHEN st.success THEN st END) AS ok,
            count(DISTINCT cf) AS findings, count(DISTINCT fl) AS failures, count(DISTINCT bv) AS boardFindings
     ORDER BY updatedAt DESC
     LIMIT $chainCap`
}

/** Recon findings the agent confirmed, and the ones that count as proof (a proof type, confidence >= 70). */
export function confirmsCypher(): string {
  return `MATCH (cf:ChainFinding)-[:CONFIRMS]->(n:${FINDING_LABEL_EXPR}) WHERE ${tenant('cf')} AND ${tenant('n')}
     RETURN count(DISTINCT n) AS confirmed,
            count(DISTINCT CASE WHEN ${proofChainFinding('cf')} THEN n END) AS proven`
}

/**
 * `promoted`: the agent's own vulnerabilities the chains' findings are on the
 * board as (boardFinding's rule). A chain never CONFIRMS the agent's own
 * finding, so this set and the confirmed one never share a node.
 */
export function promotedCypher(): string {
  return `MATCH ${boardFinding('pf:ChainFinding', 'pv')} AND ${tenant('pf')}
     RETURN count(DISTINCT pv) AS promoted`
}

/** Every step of every chain, and the ones that succeeded (steps keyed as the chain table keys them). */
export function stepTotalsCypher(): string {
  return `MATCH (ac:AttackChain) WHERE ${tenant('ac')}
     MATCH (st:ChainStep {chain_id: ac.chain_id, user_id: ac.user_id, project_id: $pid})
     RETURN count(DISTINCT st) AS steps, count(DISTINCT CASE WHEN st.success = true THEN st END) AS ok`
}

export function toolsCypher(): string {
  return `MATCH (st:ChainStep) WHERE ${tenant('st')} AND coalesce(st.tool_name, '') <> ''
     RETURN st.tool_name AS tool, count(*) AS uses, count(CASE WHEN st.success = true THEN 1 END) AS succeeded
     ORDER BY uses DESC, tool
     LIMIT $toolCap`
}

export function stepActivityCypher(): string {
  return `MATCH (st:ChainStep) WHERE ${tenant('st')} AND st.created_at IS NOT NULL
       AND datetime(st.created_at) >= datetime() - duration({days: $days})
     RETURN toString(date(datetime(st.created_at))) AS day,
            count(CASE WHEN st.success = true THEN 1 END) AS succeeded,
            count(CASE WHEN NOT coalesce(st.success, false) THEN 1 END) AS failed`
}

export function findingActivityCypher(): string {
  return `MATCH (cf:ChainFinding) WHERE ${tenant('cf')} AND cf.created_at IS NOT NULL
       AND datetime(cf.created_at) >= datetime() - duration({days: $days})
     RETURN toString(date(datetime(cf.created_at))) AS day, count(*) AS findings`
}

export function findingTypesCypher(): string {
  return `MATCH (cf:ChainFinding) WHERE ${tenant('cf')}
     RETURN coalesce(cf.finding_type, 'unknown') AS type, count(*) AS n
     ORDER BY n DESC, type`
}

/** The newest failures, as whole nodes: stripStepContent decides what of them leaves. */
export function failuresCypher(): string {
  return `MATCH (fl:ChainFailure) WHERE ${tenant('fl')}
     OPTIONAL MATCH (ac:AttackChain) WHERE ${tenant('ac')} AND ac.chain_id = fl.chain_id
     RETURN fl AS node, coalesce(ac.title, fl.chain_id) AS chain
     ORDER BY toString(fl.created_at) DESC
     LIMIT $failureCap`
}

/** One chain's ordered steps, as whole nodes, with their targets, products and failures. */
export function chainStepsCypher(): string {
  return `MATCH (st:ChainStep) WHERE ${tenant('st')} AND st.chain_id = $chain
     OPTIONAL MATCH (st)-[:STEP_TARGETED]->(tg)
     OPTIONAL MATCH (st)-[:PRODUCED]->(cf:ChainFinding)
     OPTIONAL MATCH (cf)-[:CONFIRMS]->(n)
     OPTIONAL MATCH ${boardFinding('cf', 'bv')}
     OPTIONAL MATCH (st)-[:FAILED_WITH]->(fl:ChainFailure)
     WITH st, collect(DISTINCT coalesce(tg.address, tg.name, toString(tg.number))) AS targets,
          collect(DISTINCT {node: cf, confirms: coalesce(n.id, n.finding_id), board: bv.name}) AS produced,
          collect(DISTINCT fl) AS failures
     RETURN st AS node, targets, produced, failures
     ORDER BY st.iteration
     LIMIT $stepCap`
}

export function chainNodeCypher(): string {
  return `MATCH (ac:AttackChain) WHERE ${tenant('ac')} AND ac.chain_id = $chain RETURN ac AS node LIMIT 1`
}

interface Neo4jNode { labels?: string[]; properties?: Record<string, unknown> }

/** A driver node as the shape stripStepContent knows: `{ labels, properties }`. */
export function asStepNode(n: unknown, fallback: string): StepContentNode {
  const node = (n ?? {}) as Neo4jNode
  return { labels: Array.isArray(node.labels) && node.labels.length ? node.labels : [fallback], properties: { ...(node.properties ?? {}) } }
}

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)
const iso = (v: unknown): string | null => {
  if (v === null || v === undefined) return null
  if (typeof v === 'string') return v
  const s = String(v)
  return s && s !== '[object Object]' ? s : null
}

function stepOutput(p: Record<string, unknown>): string | null {
  return str(p.output_summary) ?? str(p.output_analysis) ?? str(p.error_message) ?? str(p.thought) ?? null
}

async function readChainDetail(session: Session, keys: TenantKeys, chain: string, access: Access) {
  const head = (await session.run(chainNodeCypher(), { ...keys, chain })).records[0] as Rec | undefined
  if (!head) return null
  const res = await session.run(chainStepsCypher(), { ...keys, chain, stepCap: int(STEP_CAP) })
  const rows = res.records as Rec[]
  // Every chain node of the answer, in one array, stripped together BEFORE anything is shaped.
  const nodes: StepContentNode[] = [asStepNode(head.get('node'), 'AttackChain')]
  const layout = rows.map(r => {
    const stepIdx = nodes.push(asStepNode(r.get('node'), 'ChainStep')) - 1
    const produced = ((r.get('produced') as { node: unknown; confirms: unknown; board?: unknown }[]) ?? []).filter(p => p?.node)
      .map(p => ({ idx: nodes.push(asStepNode(p.node, 'ChainFinding')) - 1, confirms: str(p.confirms), board: str(p.board) }))
    const failures = ((r.get('failures') as unknown[]) ?? []).filter(Boolean)
      .map(f => nodes.push(asStepNode(f, 'ChainFailure')) - 1)
    const targets = ((r.get('targets') as unknown[]) ?? []).filter((t): t is string => typeof t === 'string' && t !== '')
    return { stepIdx, produced, failures, targets }
  })
  const safe = stripStepContent(nodes, access)
  const steps: ChainStepRow[] = layout.map(l => {
    const p = safe[l.stepIdx].properties
    return {
      iteration: p.iteration == null ? null : toNum(p.iteration),
      phase: str(p.phase), tool: str(p.tool_name), success: typeof p.success === 'boolean' ? p.success : null,
      targets: l.targets.slice(0, 5),
      output: stepOutput(p),
      produced: l.produced.map(x => ({
        type: str(safe[x.idx].properties.finding_type), title: str(safe[x.idx].properties.title), confirms: x.confirms, board: x.board,
      })),
      failures: l.failures.map(i => ({ type: str(safe[i].properties.failure_type), tool: str(safe[i].properties.tool_name), lesson: str(safe[i].properties.lesson_learned) })),
    }
  })
  const findings = layout.flatMap(l => l.produced.map(x => ({
    type: str(safe[x.idx].properties.finding_type), title: str(safe[x.idx].properties.title),
    severity: str(safe[x.idx].properties.severity), confirms: x.confirms, board: x.board,
  })))
  return {
    steps,
    chainFindings: findings,
    chainFailures: steps.flatMap(s => s.failures),
    finalOutcome: str(safe[0].properties.final_outcome),
  }
}

/** The days of the window, oldest first, each with its step outcomes and findings (UTC). */
export function activitySeries(steps: Rec[], findings: Rec[], now: Date, days = ACTIVITY_DAYS) {
  const out = new Map<string, { date: string; succeeded: number; failed: number; findings: number }>()
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i)).toISOString().slice(0, 10)
    out.set(d, { date: d, succeeded: 0, failed: 0, findings: 0 })
  }
  for (const r of steps) {
    const e = out.get(String(r.get('day') ?? ''))
    if (e) { e.succeeded += toNum(r.get('succeeded')); e.failed += toNum(r.get('failed')) }
  }
  for (const r of findings) {
    const e = out.get(String(r.get('day') ?? ''))
    if (e) e.findings += toNum(r.get('findings'))
  }
  return [...out.values()]
}

export async function readChains(keys: TenantKeys, access: Access, chain: string | null, now = new Date()): Promise<ChainsAnswer> {
  const [list, table, confirms, promoted, totals, tools, stepDays, findingDays, types, failures, detail] = await Promise.all([
    block('chain counts', async s => (await s.run(chainListCypher(), { ...keys })).records as Rec[]),
    block('chain table', async s => (await s.run(chainTableCypher(), { ...keys, chainCap: int(CHAIN_CAP) })).records as Rec[]),
    block('confirms', async s => (await s.run(confirmsCypher(), { ...keys })).records[0] as Rec | undefined),
    block('promoted', async s => (await s.run(promotedCypher(), { ...keys })).records[0] as Rec | undefined),
    block('step totals', async s => (await s.run(stepTotalsCypher(), { ...keys })).records[0] as Rec | undefined),
    block('tools', async s => (await s.run(toolsCypher(), { ...keys, toolCap: int(TOOL_CAP) })).records as Rec[]),
    block('step activity', async s => (await s.run(stepActivityCypher(), { ...keys, days: int(ACTIVITY_DAYS) })).records as Rec[]),
    block('finding activity', async s => (await s.run(findingActivityCypher(), { ...keys, days: int(ACTIVITY_DAYS) })).records as Rec[]),
    block('finding types', async s => (await s.run(findingTypesCypher(), { ...keys })).records as Rec[]),
    block('failures', async s => (await s.run(failuresCypher(), { ...keys, failureCap: int(FAILURE_CAP) })).records as Rec[]),
    chain ? block('chain steps', s => readChainDetail(s, keys, chain, access)) : Promise.resolve(undefined),
  ])
  // Counts that could not be read would show as "no chains": the answer fails instead.
  if (list === null || table === null || confirms === null || promoted === null || totals === null || tools === null || stepDays === null ||
      findingDays === null || types === null || failures === null) {
    throw new Error('a chain block could not be read')
  }
  // The report's own chain rows and filter (reportData queryAttackChains): a chain without a title is not counted there.
  const titled = list.filter(r => r.get('title'))
  const failureNodes = failures.map(r => asStepNode(r.get('node'), 'ChainFailure'))
  const safeFailures = stripStepContent(failureNodes, access)
  const typeRows = types.map(r => ({ type: String(r.get('type')), count: toNum(r.get('n')) }))
  const chains: ChainListRow[] = table.map(r => ({
    chainId: String(r.get('chainId') ?? ''), title: String(r.get('title') ?? ''), status: str(r.get('status')),
    pathType: str(r.get('pathType')), phases: ((r.get('phases') as unknown[]) ?? []).filter((p): p is string => typeof p === 'string'),
    steps: toNum(r.get('steps')), ok: toNum(r.get('ok')), findings: toNum(r.get('findings')), failures: toNum(r.get('failures')),
    boardFindings: toNum(r.get('boardFindings')),
    updatedAt: iso(r.get('updatedAt')),
  }))
  const stepsTotal = toNum(totals?.get('steps'))
  const okTotal = toNum(totals?.get('ok'))
  const answer: ChainsAnswer = {
    raw: readsStepContent(access),
    kpis: {
      chains: titled.length,
      active: titled.filter(r => r.get('status') === 'active').length,
      completed: titled.filter(r => r.get('status') === 'completed').length,
      aborted: titled.filter(r => r.get('status') === 'aborted').length,
      steps: stepsTotal,
      ok: okTotal,
      failed: Math.max(0, stepsTotal - okTotal),
      findings: titled.reduce((n, r) => n + toNum(r.get('findings')), 0),
      confirms: toNum(confirms?.get('confirmed')),
      confirmsProof: toNum(confirms?.get('proven')),
      promoted: toNum(promoted?.get('promoted')),
    },
    chains,
    findingTypes: typeRows.map(t => ({ ...t, proof: (PROOF_TYPES as readonly string[]).includes(t.type) })),
    failures: safeFailures.map((n, i) => ({
      chainId: String(n.properties.chain_id ?? ''), chain: String(failures[i].get('chain') ?? ''),
      type: str(n.properties.failure_type), tool: str(n.properties.tool_name), lesson: str(n.properties.lesson_learned),
    })),
    tools: tools.map(r => ({ tool: String(r.get('tool')), uses: toNum(r.get('uses')), succeeded: toNum(r.get('succeeded')) })),
    activity: activitySeries(stepDays, findingDays, now),
  }
  if (chain) {
    if (detail === null) throw new Error('the chain steps could not be read')
    if (detail) Object.assign(answer, detail)
    else Object.assign(answer, { steps: [], chainFindings: [], chainFailures: [], finalOutcome: null })
  }
  return answer
}
