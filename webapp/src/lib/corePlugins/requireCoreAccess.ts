import { NextResponse } from 'next/server'
import { accessAllowsNewWork } from './accessCondition'
import { accessEndedReason } from './copy'
import { CORE_PLUGINS } from './index.generated'
import { coreOperationRefusal, type CoreOperationRefusal } from './maintenance'
import { alwaysAvailable } from './safetyFloor'
import { CORE_RECORD } from './server.generated'

/**
 * The refusal of new work in a Core plugin whose access is locked, or while any Core plugin is being
 * installed. The core asks it before every action a plugin registers; a plugin never asks for itself.
 * Server only.
 *
 * An action of the core's own list, or of the manifest's `alwaysAvailable`, is never refused, and no
 * safety check of the core reads this: a lock stops new work and nothing else.
 */
export interface CoreAccessRefusal {
  status: 403 | 404
  code: 'core_access_locked' | 'core_plugin_not_installed'
  error: string
}

export async function requireCoreAccess(pluginId: string, action: string): Promise<CoreAccessRefusal | CoreOperationRefusal | null> {
  const plugin = CORE_RECORD?.plugins.find((p) => p.id === pluginId)
  if (alwaysAvailable(action, plugin?.alwaysAvailable)) return null
  if (!plugin) return { status: 404, code: 'core_plugin_not_installed', error: 'This plugin is not installed.' }
  if (await accessAllowsNewWork(plugin)) return coreOperationRefusal()
  const name = CORE_PLUGINS.find((p) => p.id === pluginId)?.displayName ?? pluginId
  return { status: 403, code: 'core_access_locked', error: accessEndedReason(name) }
}

/** requireCoreAccess as a route's answer. */
export async function coreAccessResponse(pluginId: string, action: string): Promise<NextResponse | null> {
  const refused = await requireCoreAccess(pluginId, action)
  return refused && NextResponse.json({ error: refused.error, code: refused.code }, { status: refused.status })
}
