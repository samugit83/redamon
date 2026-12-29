import prisma from '@/lib/prisma'
import { liveAgentWork, liveScans } from '@/lib/authz/adminOperations'
import { WRITER_KIND_PHRASE, type WriterKind } from '@/lib/authz/projectWriters'
import { ACTIVATION_STATE_ACTIVATING, HOLDS, isStale } from '@/lib/graphHold'
import { nodeFilterHeartbeatIsStale } from '@/lib/nodeFilterRun'
import { LIVE_TRIAGE_STATUSES, heartbeatIsStale } from '@/lib/triageRun'

/**
 * What a Core operation would cut off: it rebuilds and restarts the agent, the scan engine and the
 * webapp. Every kind of run on every project, named with its project, for Root alone.
 */
export interface ActiveWork {
  /** "a full recon scan on Acme web". */
  running: string[]
  /** The services that could not say what they run. Nothing is installed on a guess. */
  unverified: ('scans' | 'agent')[]
}

interface Item {
  what: string
  projectId: string
}

const scanPhrase = (kind: string) => (Object.hasOwn(WRITER_KIND_PHRASE, kind) ? WRITER_KIND_PHRASE[kind as WriterKind] : WRITER_KIND_PHRASE.scan)

/** The project imports this process is in the middle of. On globalThis, because Next.js loads this module once per bundle. */
const IMPORTS = Symbol.for('redamon.core-plugins.imports')
const importing = ((globalThis as unknown as Record<symbol, { count: number } | undefined>)[IMPORTS] ??= { count: 0 })

export const importsRunning = () => (importing.count > 0 ? ['a project import'] : [])

/** Runs an import as work that an installation waits for: a restart would leave the project half made. */
export async function asImport<T>(run: () => Promise<T>): Promise<T> {
  importing.count++
  try {
    return await run()
  } finally {
    importing.count--
  }
}

export interface WorkRefusal {
  code: 'work_running' | 'work_unknown'
  message: string
  /** For `work_running`: what runs, by project. */
  work: string[]
}

/** Why a Core operation cannot start now, in the words of that operation; null when nothing runs. */
export async function workRefusal(doing: 'Installing' | 'Removing', done: 'installed' | 'removed'): Promise<WorkRefusal | null> {
  const { running, unverified } = await activeWork()
  if (running.length > 0) {
    return { code: 'work_running', work: running, message: `Stop what is running first: ${running.join(', ')}. ${doing} restarts RedAmon.` }
  }
  if (unverified.length === 0) return null
  const asked = unverified.map((s) => (s === 'scans' ? 'a scan' : 'an agent run')).join(' or ')
  return { code: 'work_unknown', work: [], message: `RedAmon could not check whether ${asked} is under way, so nothing was ${done}. Try again.` }
}

export async function activeWork(): Promise<ActiveWork> {
  const [scans, agent, dispatching, triage, applies, held] = await Promise.all([
    liveScans(),
    liveAgentWork(),
    // Claimed by the dispatcher and not yet known to the orchestrator.
    prisma.jobQueue.findMany({ where: { status: 'dispatching' }, select: { kind: true, projectId: true } }),
    prisma.triageRun.findMany({ where: { status: { in: [...LIVE_TRIAGE_STATUSES] } }, select: { projectId: true, heartbeatAt: true } }),
    prisma.nodeFilterRun.findMany({ where: { status: 'running' }, select: { projectId: true, heartbeatAt: true } }),
    // The webapp itself rebuilds this project's graph, or moves it to a new owner.
    prisma.project.findMany({ where: { activationState: { in: [...HOLDS] } }, select: { id: true, activationState: true, activationStartedAt: true } }),
  ])
  const items: Item[] = [
    ...(scans.ok ? scans.value.map((s) => ({ what: scanPhrase(s.kind), projectId: s.project_id })) : []),
    ...dispatching.map((j) => ({ what: scanPhrase(j.kind), projectId: j.projectId })),
    ...(agent.ok ? agent.value.sessions.filter((s) => s.running).map((s) => ({ what: 'an agent run', projectId: s.projectId })) : []),
    ...(agent.ok ? agent.value.codefixProjects.map((projectId) => ({ what: 'a CodeFix run', projectId })) : []),
    ...triage.filter((r) => !heartbeatIsStale(r.heartbeatAt)).map((r) => ({ what: WRITER_KIND_PHRASE.triage, projectId: r.projectId })),
    ...applies.filter((r) => !nodeFilterHeartbeatIsStale(r.heartbeatAt)).map((r) => ({ what: WRITER_KIND_PHRASE.node_filter, projectId: r.projectId })),
    ...held.filter((p) => !isStale(p.activationStartedAt, Date.now())).map((p) => ({
      what: p.activationState === ACTIVATION_STATE_ACTIVATING ? 'a version activation' : 'an ownership transfer', projectId: p.id,
    })),
  ]
  const projects = items.length === 0 ? [] : await prisma.project.findMany({
    where: { id: { in: [...new Set(items.map((i) => i.projectId))] } }, select: { id: true, name: true },
  })
  const names = new Map(projects.map((p) => [p.id, p.name]))
  return {
    running: [
      ...new Set(items.map((i) => `${i.what} on ${names.get(i.projectId) ?? 'a deleted project'}`)),
      ...importsRunning(),
    ],
    unverified: [...(scans.ok ? [] : ['scans' as const]), ...(agent.ok ? [] : ['agent' as const])],
  }
}
