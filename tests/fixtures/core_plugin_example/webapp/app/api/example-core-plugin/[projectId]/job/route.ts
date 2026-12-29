import { NextResponse, type NextRequest } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { coreFeatureAvailable } from '@/lib/coreHooks/features'
import { readPluginJob, startPluginJob } from '@/lib/coreHooks/orchestrator'

type Context = { params: Promise<{ projectId: string }> }

const job = (projectId: string) => ({ pluginId: 'example-core-plugin', kind: 'example_job', projectId })

export async function GET(request: NextRequest, { params }: Context) {
  const { projectId } = await params
  const auth = await requirePermission(request, 'recon:read', { projectId })
  if (auth instanceof NextResponse) return auth
  return readPluginJob(job(projectId))
}

export async function POST(request: NextRequest, { params }: Context) {
  const { projectId } = await params
  const auth = await requirePermission(request, 'recon:scan', { projectId })
  if (auth instanceof NextResponse) return auth
  if (!(await coreFeatureAvailable('example_feature'))) {
    return NextResponse.json({ error: 'The example feature is not available.' }, { status: 403 })
  }
  // What they may be is checked in the orchestrator's part, where they are used.
  const { text, seconds } = (await request.json().catch(() => ({}))) as { text?: unknown; seconds?: unknown }
  return startPluginJob(job(projectId), auth.effective.userId, { text, seconds })
}
