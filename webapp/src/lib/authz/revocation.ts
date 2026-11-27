/**
 * Losing access stops the person's live work (step 5.9; SH-11, SH-12, SH-41, OQ-13): the one path
 * every reduction of access takes once its change has committed. A ticket is checked only when its
 * socket opens and a queued or scheduled scan only when it fires, so the change alone would leave a
 * run, a terminal or a triage run going on access that is gone.
 *
 * `onAccessReduced(projectId, userId, reason)` plays the reason's plan (PLANS):
 * - on one project (a share revoked, left, expired, force-revoked or narrowed; the owner's consent
 *   withdrawn): the person's agent runs there stop (`/agent-sessions/stop-for`), their sockets there
 *   close (`/ws/close` with the project, which also reaches an admin's act-as sockets as them), their
 *   queued scans that have not started are cancelled and their schedules paused when they may no
 *   longer start them (the same check the queue and the scheduler make when the work fires, so a
 *   narrowing that keeps Run scans cancels nothing), and a live triage run they started is stopped;
 * - on the account: a disable keeps what step 2.3 did (runs stopped, every socket closed with scope
 *   `account`, the account's own impersonations ended; its deferred work is skipped while it is
 *   disabled and resumes after an enable); a session-version bump (a sign-out everywhere, a
 *   promotion) closes every socket (`account`) and ends the impersonations; a capability removal
 *   (a demotion too) does the project plan on every project of the
 *   person, sockets with scope `account` because its callers raise the session version too; a
 *   deletion does that too; a device session's revoke and a lost legacy terminal grant close sockets
 *   with the default scope (the terminal ones only for the grant).
 * The person's Kali sandboxes follow last (group 1, lib/sandbox/lifecycle.ts), once the agent has
 * ended the work running in them: a project reason stops their instances that mount a project they
 * may no longer use (both views, own and act-as); a disable, a deletion, a capability removal, a
 * sign-out everywhere or a credentials reset (and the sign-in of its link) stops both views.
 * Scans already running finish (OQ-13). The person's MCP tokens fail on their next call (every MCP
 * tool asks projectAccess() and can() per call); an Agent in the Loop driver's step leases end with
 * the run they belong to; open pages follow the stale-access poll.
 *
 * Each step is best effort and never throws: a failure is logged `[rbac] revocation step failed
 * step=<name>` (beside the helper's own `[rbac] socket-close failed` / `[rbac] agent-stop failed`)
 * and reported in the answer, and the change that called it stands. Calling it twice, or twice at
 * once, stops nothing twice: each job and schedule is changed by an update conditional on its state,
 * in one transaction with its audit row (`job_queue.cancelled`, `scan_schedule.paused`), and only the
 * update that changed it writes the row and tells the owner.
 */
import prisma from '@/lib/prisma'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import { closeAgentSockets } from '@/lib/agentSockets'
import { AgentUnreachableError, agentFetch } from '@/lib/agentFetch'
import { safeErrorCode } from '@/lib/routeErrors'
import { WS_SOCKETS, type WsSocket } from '@/lib/wsTicket'
import { findLiveTriageRun, LIVE_TRIAGE_STATUSES } from '@/lib/triageRun'
import { stopRun } from '@/lib/triage/actions'
import { endOpenImpersonationsQuietly } from './actAs'
import { navigatorRuns } from '@/lib/navigator/runRegistry'
import { now } from './clock'
import { rbacFlags } from './flags'
import { queuedJobPermissions } from './queuedJobPermissions'
import { actorScanRefusal, actorScanRefusalReason, noticeSchedulePaused, type ActorScanRefusal } from './scanActor'
import { cancelUserTradecraftJobs } from '@/lib/tradecraft/deleteCleanup'
import { sandboxAccessChanged, sandboxAccountEnded, type AccountEndReason, type SandboxHookOutcome } from '@/lib/sandbox/lifecycle'
import type { SandboxActor } from '@/lib/sandbox/gateway'
import { cancelPersonJobs } from '@/lib/sourceCode/server'

/** What ended the person's access to one project. */
export type ProjectReduction =
  | 'share_revoked' | 'share_left' | 'share_expired' | 'share_force_revoked' | 'share_reduced' | 'consent_withdrawn'
  | 'navigator_disallowed'

/** What ended or narrowed the account's access everywhere. */
export type AccountReduction =
  | 'account_disabled' | 'account_deleted' | 'capability_removed'
  | 'sessions_revoked' | 'role_promoted' | 'credentials_reset' | 'reset_link_used' | 'root_transferred'
  | 'device_session_revoked' | 'terminal_grant_removed'

export type AccessReducedReason = ProjectReduction | AccountReduction

export type RevocationStep =
  | 'stop_runs' | 'close_sockets' | 'cancel_queued_scans' | 'pause_schedules' | 'stop_triage_run' | 'stop_navigator_runs'
  | 'cancel_tradecraft_jobs' | 'sandbox'

export type Counted<K extends string> = { [P in K]: number } | { error: string }

export interface LiveWorkStopped {
  /** Absent when the plan stops no run. */
  runs?: Counted<'stopped'>
  sockets: Counted<'closed'>
  /** Absent when the plan leaves deferred work to its own check (a disable, a sign-out). */
  scans?: Counted<'cancelled'>
  schedules?: Counted<'paused'>
  triage?: Counted<'stopped'>
  /** AI Navigator answers being written, ended in every plan (a stream outlives its login like a socket). */
  navigator?: Counted<'stopped'>
  /** The account's Tradecraft ingestion jobs flagged as cancelled; absent when the plan keeps them. */
  tradecraft?: Counted<'cancelled'>
  /** The person's Kali sandbox instances stopped; absent when the plan leaves them. */
  sandbox?: Counted<'stopped'>
  /** White-box snapshot and brief jobs the person started, cancelled; absent when none ran. */
  code?: Counted<'cancelled'>
  /** The steps that failed, each logged. */
  failed: RevocationStep[]
}

/** The agent part as the account routes have always answered it (`agent: {runs?, sockets}`). */
export interface AgentWorkEnded {
  runs?: Counted<'stopped'>
  sockets: Counted<'closed'>
}

interface Plan {
  stopRuns: boolean
  closeScope: 'access' | 'account'
  kinds: readonly WsSocket[]
  deferredScans: boolean
  triage: boolean
  /** The account's own impersonations as an admin end: every caller that ends its sessions. */
  endImpersonations: boolean
  /**
   * The account's own Tradecraft ingestion jobs stop (D-10): its library is its own, so only an
   * account that can no longer act (disabled, deleted) loses them; a share's loss touches none.
   */
  tradecraftJobs: boolean
  /**
   * The person's Kali sandboxes (group 1): `reconcile` stops the instances that mount a project the
   * person may no longer use, `stop` ends both views (an account that can no longer have one), `none`
   * leaves them (no project or account access was lost).
   */
  sandbox: 'reconcile' | 'stop' | 'none'
}

const PROJECT: Plan = { stopRuns: true, closeScope: 'access', kinds: WS_SOCKETS, deferredScans: true, triage: true, endImpersonations: false, tradecraftJobs: false, sandbox: 'reconcile' }
const SESSIONS: Plan = { stopRuns: false, closeScope: 'account', kinds: WS_SOCKETS, deferredScans: false, triage: false, endImpersonations: true, tradecraftJobs: false, sandbox: 'none' }

export const PLANS: Readonly<Record<AccessReducedReason, Readonly<Plan>>> = Object.freeze({
  share_revoked: PROJECT,
  share_left: PROJECT,
  share_expired: PROJECT,
  share_force_revoked: PROJECT,
  share_reduced: PROJECT,
  consent_withdrawn: PROJECT,
  // The owner turned "AI Navigator for collaborators" off: only the Navigator step, no agent run,
  // socket or scan of the collaborator is touched.
  navigator_disallowed: { stopRuns: false, closeScope: 'access', kinds: [], deferredScans: false, triage: false, endImpersonations: false, tradecraftJobs: false, sandbox: 'none' },
  account_disabled: { ...SESSIONS, stopRuns: true, tradecraftJobs: true, sandbox: 'stop' },
  // The user DELETE ends a deleted admin's impersonations itself, closing what they opened.
  account_deleted: { stopRuns: true, closeScope: 'account', kinds: WS_SOCKETS, deferredScans: true, triage: true, endImpersonations: false, tradecraftJobs: true, sandbox: 'stop' },
  capability_removed: { stopRuns: true, closeScope: 'account', kinds: WS_SOCKETS, deferredScans: true, triage: true, endImpersonations: true, tradecraftJobs: false, sandbox: 'stop' },
  // A sign-out everywhere also revokes every MCP token: a stolen `kali:exec` token's handler or
  // process must not live on in the sandbox under its hold, so both views stop, as for a reset.
  sessions_revoked: { ...SESSIONS, sandbox: 'stop' },
  // A promotion only raises the session version: nothing was lost, so the sandbox is left alone.
  role_promoted: { ...SESSIONS, sandbox: 'none' },
  // A reset is the account's recovery: whatever runs in its Kali sandbox may be someone else's, so
  // both views stop and the next use starts clean.
  credentials_reset: { ...SESSIONS, sandbox: 'stop' },
  reset_link_used: { ...SESSIONS, sandbox: 'stop' },
  root_transferred: { ...SESSIONS, sandbox: 'none' },
  device_session_revoked: { ...SESSIONS, closeScope: 'access', endImpersonations: false, sandbox: 'none' },
  terminal_grant_removed: { ...SESSIONS, closeScope: 'access', kinds: ['kali-terminal'], endImpersonations: false, sandbox: 'none' },
})

const AGENT_TIMEOUT_MS = 10_000
const NOT_STARTED = ['queued', 'needs_review']
const ACCESS_PAUSE_REASON = 'actor_no_access'
const LEVEL_RANK: Record<string, number> = { read: 1, write: 2 }
const TOGGLES = ['rawData', 'runScans', 'useAgent', 'exploit', 'manage'] as const

type ShareGrant = { access: string } & Partial<Record<(typeof TOGGLES)[number], boolean>>

/** Whether a share change narrows what it gives: a lower level, or a toggle turned off. */
export function isAccessReduction(before: ShareGrant, after: ShareGrant): boolean {
  if ((LEVEL_RANK[after.access] ?? 0) < (LEVEL_RANK[before.access] ?? 0)) return true
  return TOGGLES.some((t) => before[t] === true && after[t] !== true)
}

/** The agent part of a result, in the shape the account routes answer. */
export function agentWorkOf(stopped: LiveWorkStopped): AgentWorkEnded {
  return { ...(stopped.runs ? { runs: stopped.runs } : {}), sockets: stopped.sockets }
}

/**
 * Stops the account's agent runs, on these projects only when named. Never throws; a failure is
 * logged `[rbac] agent-stop failed` and answered. An empty list names nothing, so nothing is asked.
 */
export async function stopAgentRuns(userId: string, projectIds?: readonly string[]): Promise<Counted<'stopped'>> {
  if (projectIds && projectIds.length === 0) return { stopped: 0 }
  const failed = (reason: string) => {
    console.error(`[rbac] agent-stop failed user=${userId}${projectIds ? ` projects=${projectIds.join(',')}` : ''}: ${reason}`)
    return { error: reason }
  }
  let res: Response
  try {
    res = await agentFetch('/agent-sessions/stop-for', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(projectIds ? { user_id: userId, project_ids: projectIds } : { user_id: userId }),
    }, { timeoutMs: AGENT_TIMEOUT_MS })
  } catch (err) {
    return failed(err instanceof AgentUnreachableError ? 'agent_unreachable' : safeErrorCode(err))
  }
  if (!res.ok) return failed(`agent_http_${res.status}`)
  const body = await res.json().catch(() => null) as { stopped?: unknown } | null
  return { stopped: typeof body?.stopped === 'number' ? body.stopped : 0 }
}

/**
 * Whether the person may still start each deferred scan, asked once per project and permission
 * list: the dispatch's and the scheduler's own check (scanActor.ts), read fresh.
 */
function refusalCheck(userId: string) {
  const seen = new Map<string, Promise<ActorScanRefusal | null>>()
  return (projectId: string, permissions: ReturnType<typeof queuedJobPermissions>) => {
    const key = `${projectId}|${permissions.join(',')}`
    let pending = seen.get(key)
    if (!pending) {
      pending = actorScanRefusal(userId, projectId, permissions)
      seen.set(key, pending)
    }
    return pending
  }
}

async function cancelQueuedScans(
  userId: string, projectId: string | null, reason: AccessReducedReason, refused: ReturnType<typeof refusalCheck>,
): Promise<number> {
  const jobs = await prisma.jobQueue.findMany({
    where: { userId, status: { in: NOT_STARTED }, ...(projectId ? { projectId } : {}) },
    select: { id: true, projectId: true, kind: true, payload: true },
  })
  let cancelled = 0
  for (const job of jobs) {
    const refusal = await refused(job.projectId, queuedJobPermissions(job.kind, job.payload))
    if (!refusal) continue
    const blocked = reason === 'consent_withdrawn'
      ? { code: 'owner_consent_withdrawn', text: "The project's owner withdrew the consent to spend their credentials." }
      : { code: ACCESS_PAUSE_REASON, text: actorScanRefusalReason(refusal, 'queued') }
    const done = await auditedTransaction(prisma, async (tx) => {
      const { count } = await tx.jobQueue.updateMany({
        where: { id: job.id, userId, status: { in: NOT_STARTED } },
        data: { status: 'canceled', blockedCode: blocked.code, blockedReason: blocked.text, finishedAt: now() },
      })
      if (count !== 1) return false
      await writeAuditTx(tx, {
        actorId: null,
        projectId: job.projectId,
        action: 'job_queue.cancelled',
        targetType: 'jobQueue',
        targetId: job.id,
        after: {
          reason: blocked.code, projectId: job.projectId, kind: job.kind, userId,
          permission: refusal.permission, refusal: refusal.reason, revocation: reason,
        },
        source: 'system',
      })
      return true
    })
    if (done) cancelled += 1
  }
  return cancelled
}

async function pauseSchedules(
  userId: string, projectId: string | null, reason: AccessReducedReason, refused: ReturnType<typeof refusalCheck>,
): Promise<number> {
  const schedules = await prisma.scanSchedule.findMany({
    where: { userId, enabled: true, ...(projectId ? { projectId } : {}) },
    select: { id: true, projectId: true, label: true, scanMode: true },
  })
  let paused = 0
  for (const schedule of schedules) {
    const refusal = await refused(schedule.projectId, queuedJobPermissions('full_recon', { mode: schedule.scanMode }))
    if (!refusal) continue
    const done = await auditedTransaction(prisma, async (tx) => {
      // Only while it still runs as this person: a confirmation since the read made someone else its actor.
      const { count } = await tx.scanSchedule.updateMany({
        where: { id: schedule.id, userId, enabled: true },
        data: { enabled: false, pausedReason: ACCESS_PAUSE_REASON },
      })
      if (count !== 1) return false
      await writeAuditTx(tx, {
        actorId: null,
        projectId: schedule.projectId,
        action: 'scan_schedule.paused',
        targetType: 'scanSchedule',
        targetId: schedule.id,
        after: {
          reason: ACCESS_PAUSE_REASON, projectId: schedule.projectId, userId,
          permission: refusal.permission, refusal: refusal.reason, revocation: reason,
        },
        source: 'system',
      })
      return true
    })
    if (!done) continue
    paused += 1
    await noticeSchedulePaused({ projectId: schedule.projectId, scheduleId: schedule.id, label: schedule.label, actorUserId: userId })
  }
  return paused
}

async function stopTriageRuns(userId: string, projectId: string | null, ownerId: string | undefined): Promise<number> {
  const projectIds = projectId
    ? [projectId]
    : [...new Set((await prisma.triageRun.findMany({
      where: { actorUserId: userId, status: { in: [...LIVE_TRIAGE_STATUSES] } },
      select: { projectId: true },
    })).map((r) => r.projectId))]
  let stopped = 0
  for (const pid of projectIds) {
    const live = await findLiveTriageRun(pid)
    if (!live || live.actorUserId !== userId) continue
    // The agent keys a triage run by the project's owner, the tenant.
    const owner = pid === projectId && ownerId
      ? ownerId
      : (await prisma.project.findUnique({ where: { id: pid }, select: { userId: true } }))?.userId
    if (!owner) continue
    if ((await stopRun({ userId: owner, projectId: pid }, 'app')).stopped) stopped += 1
  }
  return stopped
}

/**
 * Stops what `userId` still runs on access that `reason` ended: on `projectId`, or on the whole
 * account for an account reason (`projectId` null). `ownerId` spares a read when the caller knows
 * the project's owner. `actor` is who caused the change, named on the sandbox stop's audit row (null:
 * the system); omitted, the person signed in to the request. Never throws.
 */
export async function onAccessReduced(projectId: string, userId: string, reason: ProjectReduction, opts?: { ownerId?: string; actor?: SandboxActor }): Promise<LiveWorkStopped>
export async function onAccessReduced(projectId: null, userId: string, reason: AccountReduction, opts?: { ownerId?: string; sid?: string; actor?: SandboxActor }): Promise<LiveWorkStopped>
export async function onAccessReduced(
  projectId: string | null, userId: string, reason: AccessReducedReason,
  { ownerId, sid, actor }: { ownerId?: string; sid?: string; actor?: SandboxActor } = {},
): Promise<LiveWorkStopped> {
  const plan = PLANS[reason]
  const out: LiveWorkStopped = { sockets: { closed: 0 }, failed: [] }
  const where = `reason=${reason} user=${userId} project=${projectId ?? '-'}`
  const fail = (step: RevocationStep, code: string) => {
    console.error(`[rbac] revocation step failed step=${step} ${where}: ${code}`)
    out.failed.push(step)
    return { error: code }
  }
  async function attempt<K extends string>(step: RevocationStep, key: K, run: () => Promise<number>): Promise<Counted<K>> {
    try {
      return { [key]: await run() } as Counted<K>
    } catch (err) {
      return fail(step, safeErrorCode(err))
    }
  }

  if (plan.endImpersonations && rbacFlags().permissions) {
    await endOpenImpersonationsQuietly(userId, 'invalidated', { closeSockets: false })
  }
  if (plan.stopRuns) {
    out.runs = await stopAgentRuns(userId, projectId ? [projectId] : undefined)
    if ('error' in out.runs) fail('stop_runs', out.runs.error)
  }
  if (plan.kinds.length > 0) {
    // The agent refuses an empty `kinds` list, so a plan that closes no socket asks nothing.
    const close = await closeAgentSockets({
      userId, ...(projectId ? { projectId } : {}), kinds: [...plan.kinds], scope: plan.closeScope,
    })
    out.sockets = close.ok ? { closed: close.closed } : fail('close_sockets', close.reason)
  }
  out.navigator = await attempt('stop_navigator_runs', 'stopped', async () => stopNavigatorRuns(userId, projectId, reason, plan, sid))
  if (plan.deferredScans) {
    const refused = refusalCheck(userId)
    out.scans = await attempt('cancel_queued_scans', 'cancelled', () => cancelQueuedScans(userId, projectId, reason, refused))
    out.schedules = await attempt('pause_schedules', 'paused', () => pauseSchedules(userId, projectId, reason, refused))
  }
  if (plan.triage) out.triage = await attempt('stop_triage_run', 'stopped', () => stopTriageRuns(userId, projectId, ownerId))
  if (plan.stopRuns) {
    // White-box: the snapshot and brief jobs the person started stop with their runs (they spend the
    // owner's model credits). Never throws; reported only when one was running.
    const cancelled = await cancelPersonJobs(projectId, userId)
    if (cancelled > 0) out.code = { cancelled }
  }
  if (plan.tradecraftJobs) {
    const { flagged } = await cancelUserTradecraftJobs(userId)
    out.tradecraft = typeof flagged === 'number' ? { cancelled: flagged } : fail('cancel_tradecraft_jobs', flagged.error)
  }
  if (plan.sandbox !== 'none') {
    const outcome = await sandboxStep(plan.sandbox, reason, userId, actor)
    out.sandbox = 'error' in outcome ? fail('sandbox', outcome.error) : { stopped: outcome.stopped }
  }

  const n = (c: Counted<string> | undefined) => (c && !('error' in c) ? Object.values(c)[0] : 0)
  const total = n(out.runs) + n(out.sockets) + n(out.scans) + n(out.schedules) + n(out.triage) + n(out.navigator) + n(out.tradecraft)
    + n(out.sandbox) + n(out.code)
  if (total > 0) {
    console.info(
      `[rbac] revocation ${where} runs=${n(out.runs)} sockets=${n(out.sockets)} scans=${n(out.scans)} `
      + `schedules=${n(out.schedules)} triage=${n(out.triage)} navigator=${n(out.navigator)} tradecraft=${n(out.tradecraft)}`
      + ` sandbox=${n(out.sandbox)} code=${n(out.code)}`
      + `${out.failed.length ? ` failed=${out.failed.join(',')}` : ''}`,
    )
  }
  return out
}

/** The stop reason the orchestrator records for an account plan that ends the person's sandboxes. */
const ACCOUNT_END: Partial<Record<AccessReducedReason, AccountEndReason>> = {
  account_disabled: 'account_disabled',
  account_deleted: 'account_deleted',
  capability_removed: 'access_lost',
  sessions_revoked: 'access_lost',
  credentials_reset: 'access_lost',
  reset_link_used: 'access_lost',
}

async function sandboxStep(
  step: 'reconcile' | 'stop', reason: AccessReducedReason, userId: string, actor: SandboxActor | undefined,
): Promise<SandboxHookOutcome> {
  try {
    return step === 'reconcile'
      ? await sandboxAccessChanged([userId], actor)
      : await sandboxAccountEnded(userId, ACCOUNT_END[reason] ?? 'access_lost', actor)
  } catch (err) {
    return { error: safeErrorCode(err), stopped: 0 }
  }
}

/**
 * The AI Navigator runs a reduction ends, in the webapp's run registry (its abort ends the stream
 * to the agent, which cancels the run): the person's runs on the project for a project reason; for
 * an account reason every run of the person, the runs of one device session when the revoke names
 * it, and the runs the person opened acting as someone when the plan ends their impersonations.
 */
function stopNavigatorRuns(
  userId: string, projectId: string | null, reason: AccessReducedReason, plan: Plan, sid: string | undefined,
): number {
  const runs = navigatorRuns()
  if (projectId) return runs.abortFor({ personId: userId, projectIds: [projectId] })
  if (reason === 'device_session_revoked' && sid) return runs.abortDeviceSession(sid)
  let n = runs.abortFor({ personId: userId })
  if (plan.endImpersonations) n += runs.abortActor(userId)
  return n
}
