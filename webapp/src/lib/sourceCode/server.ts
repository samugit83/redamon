/**
 * White-box mode, server side: the project's source code, its snapshots, and which sessions pin one.
 *
 * The code itself lives only on the agent (/workspace/.code/<projectId>/<snapshotId>/, outside every
 * project folder, never mounted in a sandbox). The webapp keeps the rows: where the code comes from
 * (ProjectCodeSource), each frozen copy and its status (CodeSnapshot), and each white-box session's
 * pin (AgentSessionMode). A snapshot becomes the project's current one only once the agent reports it
 * `ready`; one that no session pins and that is not current is deleted.
 *
 * Server-side only.
 */
import prisma from '@/lib/prisma'
import { agentFetch } from '@/lib/agentFetch'

export const SNAPSHOT_STATUSES = ['pending', 'materializing', 'indexing', 'ready', 'failed'] as const
export const BRIEF_STATUSES = ['none', 'building', 'ready', 'failed', 'loop_deferred'] as const
const IN_PROGRESS = new Set(['pending', 'materializing', 'indexing'])

/** The deployment switch, the agent's WHITE_BOX_ENABLED twin. Default on. */
export function whiteBoxEnabled(): boolean {
  return (process.env.WHITE_BOX_ENABLED ?? 'true').trim().toLowerCase() !== 'false'
}

export interface WorkspaceRef { path: string }
export interface GithubRef { owner: string; repo: string; ref: string; subpath: string }
export type SourceKind = 'workspace' | 'github'
export interface ParsedSource {
  kind: SourceKind
  sourceRef: WorkspaceRef | GithubRef
  excludes: string[]
  label: string
}

const NAME = /^[A-Za-z0-9_.-]{1,100}$/

function cleanRel(raw: unknown, max: number): string | null {
  if (raw === undefined || raw === null) return ''
  if (typeof raw !== 'string' || raw.length > max || raw.includes('\0')) return null
  const text = raw.trim().replace(/^\/+|\/+$/g, '')
  if (text.split('/').some((p) => p === '..')) return null
  return text
}

/** The source a body names, or a sentence saying what is wrong with it. */
export function parseSource(body: Record<string, unknown>): ParsedSource | { error: string; field: string } {
  const kind = body.kind
  const excludesRaw = Array.isArray(body.excludes) ? body.excludes : []
  if (excludesRaw.length > 50) return { error: 'At most 50 exclude patterns.', field: 'excludes' }
  const excludes: string[] = []
  for (const e of excludesRaw) {
    const g = cleanRel(e, 200)
    if (g === null) return { error: 'An exclude pattern is not a relative glob.', field: 'excludes' }
    if (g) excludes.push(g)
  }
  if (kind === 'workspace') {
    const path = cleanRel(body.path, 300)
    if (path === null) return { error: "The folder must be a path inside the project's workspace.", field: 'path' }
    return { kind, sourceRef: { path: path || '.' }, excludes, label: `workspace:${path || '.'}` }
  }
  if (kind === 'github') {
    let owner = typeof body.owner === 'string' ? body.owner.trim() : ''
    let repo = typeof body.repo === 'string' ? body.repo.trim() : ''
    if (!repo && owner.includes('/')) [owner, repo] = owner.split('/', 2)
    repo = repo.replace(/\.git$/, '')
    if (!NAME.test(owner) || !NAME.test(repo)) return { error: 'Give the repository as owner/repo.', field: 'repo' }
    const ref = typeof body.ref === 'string' ? body.ref.trim() : ''
    if (ref.length > 200 || /\s|\.\./.test(ref)) return { error: 'The branch, tag or commit is not valid.', field: 'ref' }
    const subpath = cleanRel(body.subpath, 300)
    if (subpath === null) return { error: 'The subfolder must be a relative path.', field: 'subpath' }
    return { kind, sourceRef: { owner, repo, ref, subpath }, excludes, label: `${owner}/${repo}` }
  }
  return { error: 'kind must be workspace or github.', field: 'kind' }
}

export function isGithubRef(ref: unknown): ref is GithubRef {
  return !!ref && typeof ref === 'object' && typeof (ref as GithubRef).owner === 'string'
}

/**
 * Write a pending snapshot row and start the agent's job. The GitHub token (the person's own) is sent
 * once, in this call, and never stored. Returns the snapshot id, or the agent's refusal.
 */
export async function startSnapshot(args: {
  projectId: string
  actorId: string
  source: ParsedSource
  githubToken?: string
}): Promise<{ snapshotId: string } | { error: string; code: string; status: number }> {
  const { projectId, actorId, source } = args
  const row = await prisma.codeSnapshot.create({
    data: {
      projectId, createdById: actorId, kind: source.kind, label: source.label,
      sourceRef: source.sourceRef as object, status: 'pending',
    },
    select: { id: true },
  })
  let res: Response
  try {
    res = await agentFetch('/code-intel/snapshots', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectId, snapshotId: row.id, source: { kind: source.kind, ...source.sourceRef },
        avoid: source.excludes, label: source.label, buildBrief: true, actorId,
        ...(args.githubToken ? { githubToken: args.githubToken } : {}),
      }),
    }, { timeoutMs: 20_000 })
  } catch {
    await prisma.codeSnapshot.update({ where: { id: row.id }, data: { status: 'failed', error: 'The agent could not be reached.' } })
    return { error: 'The agent could not be reached to take the snapshot.', code: 'agent_unreachable', status: 503 }
  }
  if (!res.ok) {
    let code = 'agent_error'
    let error = 'The agent refused the snapshot.'
    try {
      const b = await res.json() as { code?: string; error?: string }
      if (typeof b.code === 'string') code = b.code
      if (typeof b.error === 'string' && res.status < 500) error = b.error
    } catch { /* keep the fixed sentence */ }
    await prisma.codeSnapshot.update({ where: { id: row.id }, data: { status: 'failed', error } })
    return { error, code, status: res.status === 503 ? 503 : 502 }
  }
  return { snapshotId: row.id }
}

/** How many white-box sessions pin each snapshot of the project. */
export async function pinCounts(projectId: string): Promise<Map<string, number>> {
  const rows = await prisma.agentSessionMode.groupBy({
    by: ['snapshotId'], where: { projectId, mode: 'white_box', snapshotId: { not: null } }, _count: { _all: true },
  })
  return new Map(rows.map((r) => [r.snapshotId as string, r._count._all]))
}

/**
 * Delete the snapshots nobody needs: not current, pinned by no session, not being built. The newest
 * failed one is kept so the tab can show why it failed. The agent deletes the files; a failure there
 * keeps the row, retried at the next refresh.
 */
export async function collectGarbage(projectId: string): Promise<string[]> {
  const source = await prisma.projectCodeSource.findUnique({ where: { projectId }, select: { currentSnapshotId: true } })
  const snaps = await prisma.codeSnapshot.findMany({
    where: { projectId }, orderBy: { createdAt: 'desc' }, select: { id: true, status: true },
  })
  const pins = await pinCounts(projectId)
  const newestFailed = snaps.find((s) => s.status === 'failed')?.id
  const doomed = snaps.filter((s) => s.id !== source?.currentSnapshotId && !pins.get(s.id)
    && !IN_PROGRESS.has(s.status) && s.id !== newestFailed)
  const removed: string[] = []
  for (const s of doomed) {
    try {
      const res = await agentFetch(`/code-intel/snapshots/${encodeURIComponent(s.id)}?projectId=${encodeURIComponent(projectId)}`,
        { method: 'DELETE' }, { timeoutMs: 15_000 })
      if (!res.ok) continue
    } catch {
      continue
    }
    await prisma.codeSnapshot.delete({ where: { id: s.id } }).catch(() => {})
    removed.push(s.id)
  }
  return removed
}

export interface StatusReport {
  status?: string
  briefStatus?: string
  commitSha?: string
  manifestSha256?: string
  stats?: unknown
  excluded?: unknown
  error?: string
  briefModel?: string
  briefStats?: unknown
}

/** Apply the agent's report on one snapshot; a `ready` one becomes current unless a newer one already is. */
export async function applyStatus(snapshotId: string, projectId: string, r: StatusReport): Promise<boolean> {
  const snap = await prisma.codeSnapshot.findUnique({ where: { id: snapshotId }, select: { id: true, projectId: true, createdAt: true, status: true } })
  if (!snap || snap.projectId !== projectId) return false
  const data: Record<string, unknown> = {}
  // A ready snapshot is immutable and may be pinned: no later report (a late retry, a cancelled
  // brief) moves it back to another status. Its brief fields still change.
  const statusLocked = snap.status === 'ready'
  if (r.status && !statusLocked && (SNAPSHOT_STATUSES as readonly string[]).includes(r.status)) data.status = r.status
  if (r.briefStatus && (BRIEF_STATUSES as readonly string[]).includes(r.briefStatus)) data.briefStatus = r.briefStatus
  if (typeof r.commitSha === 'string' && /^[0-9a-f]{0,64}$/.test(r.commitSha)) data.commitSha = r.commitSha
  if (typeof r.manifestSha256 === 'string' && /^[0-9a-f]{64}$/.test(r.manifestSha256)) data.manifestSha256 = r.manifestSha256
  if (r.stats && typeof r.stats === 'object') data.stats = r.stats as object
  if (r.excluded && typeof r.excluded === 'object') data.excluded = r.excluded as object
  if (typeof r.error === 'string') data.error = r.error.slice(0, 2000)
  if (typeof r.briefModel === 'string') data.briefModel = r.briefModel.slice(0, 200)
  if (r.briefStats && typeof r.briefStats === 'object') data.briefStats = r.briefStats as object
  await prisma.codeSnapshot.update({ where: { id: snapshotId }, data })
  if (data.status === 'ready') {
    const source = await prisma.projectCodeSource.findUnique({ where: { projectId }, select: { currentSnapshotId: true } })
    const current = source?.currentSnapshotId
      ? await prisma.codeSnapshot.findUnique({ where: { id: source.currentSnapshotId }, select: { createdAt: true, status: true } })
      : null
    if (source && (!current || current.status !== 'ready' || current.createdAt <= snap.createdAt)) {
      await prisma.projectCodeSource.update({ where: { projectId }, data: { currentSnapshotId: snapshotId } })
      await collectGarbage(projectId).catch(() => [])
    }
  }
  return true
}

const snapView = (s: {
  id: string; status: string; briefStatus: string; commitSha: string; manifestSha256: string; label: string
  stats: unknown; excluded: unknown; error: string; briefModel: string; briefStats: unknown; createdAt: Date
  updatedAt: Date; kind: string; sourceRef: unknown
}, pins: Map<string, number>) => ({
  id: s.id, status: s.status, briefStatus: s.briefStatus, commitSha: s.commitSha, manifestSha256: s.manifestSha256,
  label: s.label, kind: s.kind, sourceRef: s.sourceRef, stats: s.stats, excluded: s.excluded, error: s.error,
  briefModel: s.briefModel, briefStats: s.briefStats, createdAt: s.createdAt.toISOString(),
  updatedAt: s.updatedAt.toISOString(), pinnedBy: pins.get(s.id) ?? 0,
})

/** No progress report for this long means the agent's job is gone (a restart, a lost report). */
export const STALE_SNAPSHOT_MS = 30 * 60_000
export const STALE_BRIEF_MS = 90 * 60_000

/**
 * The agent keeps its jobs in memory and reports each step: after a restart, or a report the webapp
 * never received, a row would stay in progress forever, the tab would poll forever and Refresh and
 * Rebuild would stay disabled. A row whose step has not moved for the stale time is failed instead.
 */
export async function failStaleJobs(projectId: string, now: Date = new Date()): Promise<void> {
  await prisma.codeSnapshot.updateMany({
    where: { projectId, status: { in: [...IN_PROGRESS] }, updatedAt: { lt: new Date(now.getTime() - STALE_SNAPSHOT_MS) } },
    data: { status: 'failed', error: 'The agent stopped before finishing this snapshot. Refresh to take it again.' },
  })
  await prisma.codeSnapshot.updateMany({
    where: { projectId, briefStatus: 'building', updatedAt: { lt: new Date(now.getTime() - STALE_BRIEF_MS) } },
    data: { briefStatus: 'failed', error: 'The agent stopped before finishing the brief. Rebuild it to try again.' },
  })
}

/** What the Source Code tab and the chat chip show. Holds no code. */
export async function statusView(projectId: string) {
  await failStaleJobs(projectId)
  const source = await prisma.projectCodeSource.findUnique({ where: { projectId } })
  const snaps = await prisma.codeSnapshot.findMany({ where: { projectId }, orderBy: { createdAt: 'desc' }, take: 20 })
  const pins = await pinCounts(projectId)
  const current = snaps.find((s) => s.id === source?.currentSnapshotId) ?? null
  const latest = snaps[0] ?? null
  return {
    enabled: whiteBoxEnabled(),
    source: source ? {
      kind: source.kind, sourceRef: source.sourceRef, excludes: source.excludes, label: source.label,
      updatedAt: source.updatedAt.toISOString(),
    } : null,
    current: current ? snapView(current, pins) : null,
    latest: latest && latest.id !== current?.id ? snapView(latest, pins) : null,
    older: snaps.filter((s) => s.id !== current?.id && s.id !== latest?.id).map((s) => snapView(s, pins)),
  }
}

/** The project's current snapshot when a session may pin it now, or why not. */
export async function pinnableSnapshot(projectId: string): Promise<{ id: string; label: string; commitSha: string; manifestSha256: string } | { why: string }> {
  const source = await prisma.projectCodeSource.findUnique({ where: { projectId }, select: { currentSnapshotId: true } })
  if (!source?.currentSnapshotId) return { why: 'no_source_code' }
  const snap = await prisma.codeSnapshot.findUnique({ where: { id: source.currentSnapshotId } })
  if (!snap || snap.status !== 'ready' || !snap.manifestSha256) return { why: 'source_code_not_ready' }
  return { id: snap.id, label: snap.label, commitSha: snap.commitSha, manifestSha256: snap.manifestSha256 }
}

/**
 * Stop the snapshot and brief jobs a person started (onAccessReduced): on one project, or on every
 * project for an account reason. Best effort; never throws, and asks the agent nothing when no job
 * of theirs runs.
 */
export async function cancelPersonJobs(projectId: string | null, userId: string): Promise<number> {
  try {
    const rows = await prisma.codeSnapshot.findMany({
      where: { ...(projectId ? { projectId } : {}), createdById: userId,
               OR: [{ status: { in: [...IN_PROGRESS] } }, { briefStatus: 'building' }] },
      select: { id: true, projectId: true },
    })
    const byProject = new Map<string, string[]>()
    for (const r of rows) byProject.set(r.projectId, [...(byProject.get(r.projectId) ?? []), r.id])
    let cancelled = 0
    for (const [pid, ids] of byProject) {
      const res = await agentFetch('/code-intel/cancel', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId: pid, snapshotIds: ids }),
      }, { timeoutMs: 10_000 })
      if (!res.ok) continue
      const body = await res.json() as { cancelled?: string[] }
      cancelled += body.cancelled?.length ?? 0
    }
    return cancelled
  } catch {
    return 0
  }
}

/** Delete every snapshot file of a project on the agent (project teardown). Best effort. */
export async function deleteProjectCode(projectId: string): Promise<void> {
  try {
    await agentFetch(`/code-intel/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' }, { timeoutMs: 15_000 })
  } catch { /* the agent is down: the files stay until a later delete; they are unreachable from any session */ }
}
