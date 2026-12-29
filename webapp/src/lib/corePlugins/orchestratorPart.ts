/** The webapp's side of a Core plugin's job kinds and orchestrator routes (coreHooks/orchestrator.ts). */
import { NextResponse } from 'next/server'
import { assertGraphNotActivating } from '@/lib/activationLock'
import type { PluginJob } from '@/lib/coreHooks/orchestrator'
import { assertEngagementStartable } from '@/lib/engagementGate'
import { orchestratorFetch } from '@/lib/orchestrator'
import { normalizeOrchestratorStartError } from '@/lib/orchestratorError'
import { PLUGIN_ID_RE } from '@/lib/plugins/ids'
import prisma from '@/lib/prisma'
import { readUpstreamBody, upstreamErrorResponse, upstreamFailureResponse } from '@/lib/routeErrors'
import { scanStartFields } from '@/lib/scanJobCredential'
import { startUnderGraphLock } from '@/lib/startScan'

const ORCHESTRATOR_URL = process.env.RECON_ORCHESTRATOR_URL || 'http://localhost:8010'

function pluginUrl(pluginId: string): string {
  // Not encoded: `..` stays as it is, and the address would be one of the orchestrator's own.
  if (!PLUGIN_ID_RE.test(pluginId)) throw new Error('that is no plugin id')
  return `${ORCHESTRATOR_URL}/core-plugins/${pluginId}`
}

function jobUrl({ pluginId, kind, projectId }: PluginJob, verb: 'start' | 'status' | 'stop'): string {
  return `${pluginUrl(pluginId)}/jobs/${encodeURIComponent(kind)}/${encodeURIComponent(projectId)}/${verb}`
}

async function send(url: string, method: string, failed: string, body?: unknown): Promise<Response> {
  try {
    return await orchestratorFetch(url, {
      method,
      ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
    })
  } catch (error) {
    return upstreamFailureResponse('orchestrator', error, failed)
  }
}

export async function startJob(job: PluginJob, personId: string, params: Record<string, unknown> = {}): Promise<Response> {
  const { projectId } = job
  const failed = `Failed to start ${job.kind}`
  const project = await prisma.project.findUnique({ where: { id: projectId }, select: { userId: true } })
  if (!project) return NextResponse.json({ error: 'Project not found' }, { status: 404 })
  return startUnderGraphLock(projectId, async () => {
    const refused = (await assertGraphNotActivating(projectId)) ?? (await assertEngagementStartable(projectId))
    if (refused) return refused
    const fields = await scanStartFields(projectId, project.userId, personId)
    const answer = await send(jobUrl(job, 'start'), 'POST', failed, { user_id: project.userId, params, ...fields })
    if (answer instanceof NextResponse) return answer
    if (answer.ok) return NextResponse.json(await answer.json())
    const body = await readUpstreamBody(answer)
    const { error, limit, code } = normalizeOrchestratorStartError(body.json ?? {}, failed)
    return NextResponse.json(
      { error, code: code ?? body.code ?? 'orchestrator_error', upstreamStatus: answer.status, ...(limit ? { limit } : {}) },
      { status: answer.status },
    )
  }, { personId, ownerId: project.userId })
}

async function askJob(job: PluginJob, verb: 'status' | 'stop', failed: string): Promise<Response> {
  const answer = await send(jobUrl(job, verb), verb === 'stop' ? 'POST' : 'GET', failed)
  if (answer instanceof NextResponse) return answer
  return answer.ok ? NextResponse.json(await answer.json()) : upstreamErrorResponse('orchestrator', answer, failed, { forwardText: true })
}

export const stopJob = (job: PluginJob) => askJob(job, 'stop', `Failed to stop ${job.kind}`)
export const readJob = (job: PluginJob) => askJob(job, 'status', `Failed to read ${job.kind}`)

export async function callRoute(pluginId: string, method: string, path: string, body?: unknown): Promise<Response> {
  const own = new URL(`${pluginUrl(pluginId)}/`)
  // Read as fetch will read it: `/x/../jobs/...` is a job's address too, and a job starts only above.
  const url = path.startsWith('/') ? new URL(`${pluginUrl(pluginId)}${path}`) : null
  const rest = url?.origin === own.origin && url.pathname.startsWith(own.pathname) ? url.pathname.slice(own.pathname.length) : ''
  if (!url || !rest || /^\/*jobs(\/|$)/i.test(decodeURIComponent(rest))) throw new Error(`${path} is not a route of ${pluginId}`)
  return send(url.href, method, `${pluginId} did not answer`, body)
}
