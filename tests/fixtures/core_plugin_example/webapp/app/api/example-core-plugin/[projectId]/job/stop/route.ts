import { NextResponse, type NextRequest } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { stopPluginJob } from '@/lib/coreHooks/orchestrator'

/** It ends work, so it is one of the manifest's `alwaysAvailable`. */
export const coreAction = 'stop_job'

export async function POST(request: NextRequest, { params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params
  const auth = await requirePermission(request, 'recon:scan', { projectId })
  if (auth instanceof NextResponse) return auth
  return stopPluginJob({ pluginId: 'example-core-plugin', kind: 'example_job', projectId })
}
