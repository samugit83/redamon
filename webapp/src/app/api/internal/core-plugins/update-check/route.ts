import { NextRequest, NextResponse } from 'next/server'
import { z } from 'zod'
import { proveHost } from '@/lib/corePlugins/rootProof'
import { corePluginId, version } from '@/lib/corePlugins/schemas/fields'
import { checkCoreUpdates } from '@/lib/corePlugins/updateCheck'

/**
 * POST /api/internal/core-plugins/update-check: before `./redamon.sh update` merges a new RedAmon, finds
 * the versions of these plugins that work with it and hands them to the updater, all or none. Master
 * internal key only, checked here (the middleware allowlist is not the control).
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.strictObject({ redamon: version, coreHooks: version, plugins: z.array(corePluginId).min(1).max(100) })

const answer = (value: object, status = 200) => NextResponse.json(value, { status, headers: { 'Cache-Control': 'no-store' } })

export async function POST(request: NextRequest) {
  const proof = proveHost(request)
  if (proof instanceof NextResponse) return proof
  const asked = body.safeParse(await request.json().catch(() => null))
  if (!asked.success) return answer({ error: 'redamon, coreHooks and plugins are needed', code: 'invalid_request' }, 400)
  const { plugins, ...target } = asked.data
  return answer({ plugins: await checkCoreUpdates({ target, plugins, stage: proof }) })
}
