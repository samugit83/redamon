import { NextRequest, NextResponse } from 'next/server'
import { z } from 'zod'
import { DataDeletionFailed } from '@/lib/corePlugins/dataDeletion'
import { CoreOperationBusy } from '@/lib/corePlugins/operation'
import { CoreRemovalRefused, removableData, removeCorePluginAndData } from '@/lib/corePlugins/removal'
import { proveHost } from '@/lib/corePlugins/rootProof'
import { corePluginId } from '@/lib/corePlugins/schemas/fields'

/**
 * `./redamon.sh core-plugin remove <id> --delete-data`: GET says what would be deleted, POST deletes it
 * and asks the updater to remove the plugin. Master internal key only, checked here (the middleware
 * allowlist is not the control). A host command, because deleting needs what only the webapp reaches:
 * the database, the graph, the workspaces and the logs.
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.strictObject({ pluginId: corePluginId, typedId: z.string().max(100) })

const answer = (value: object, status = 200) => NextResponse.json(value, { status, headers: { 'Cache-Control': 'no-store' } })

function refused(e: unknown): NextResponse {
  if (e instanceof CoreRemovalRefused) return answer({ error: e.message, code: e.code }, 409)
  if (e instanceof CoreOperationBusy) return answer({ error: e.message, code: 'core_plugin_operation' }, 409)
  if (e instanceof DataDeletionFailed) {
    console.error('[core-plugins] deleting the data of a plugin failed:', e.cause ?? e.left)
    return answer({ error: `Not everything was deleted: ${e.left}. The plugin is still installed. Run the command again to delete the rest.`, code: 'data_deletion_failed' }, 500)
  }
  throw e
}

export async function GET(request: NextRequest) {
  const proof = proveHost(request)
  if (proof instanceof NextResponse) return proof
  const id = corePluginId.safeParse(request.nextUrl.searchParams.get('pluginId'))
  if (!id.success) return answer({ error: 'pluginId is not a plugin id', code: 'invalid_request' }, 400)
  return removableData(id.data).then(answer, refused)
}

export async function POST(request: NextRequest) {
  const proof = proveHost(request)
  if (proof instanceof NextResponse) return proof
  const asked = body.safeParse(await request.json().catch(() => null))
  if (!asked.success) return answer({ error: 'pluginId and typedId are needed', code: 'invalid_request' }, 400)
  return removeCorePluginAndData({ proof, ...asked.data }).then((staged) => answer(staged, 202), refused)
}
