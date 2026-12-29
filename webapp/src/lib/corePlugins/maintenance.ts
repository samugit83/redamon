import { NextResponse } from 'next/server'
import { isAtWork, liveOperations } from './operation'
import { updaterAtWork } from './operationFiles'

/**
 * The refusal of new work while a Core plugin is being installed, updated or removed: the images are
 * rebuilt and every service restarts, so a scan or an agent run started now would be cut off.
 *
 * It asks only whether an operation is under way (`CorePluginInstall.operation`, or the updater's own
 * report for one started from the command line), never which plugin, its access or a switch. Every door that starts work asks it; nothing that stops work does.
 */
export interface CoreOperationRefusal {
  status: 409
  code: 'core_plugin_operation'
  /** Read by the job queue as "wait": a queued scan keeps its place. */
  busy: string
  error: string
}

export async function coreOperationRefusal(): Promise<CoreOperationRefusal | null> {
  const atWork = (await Promise.all((await liveOperations()).map(isAtWork))).some(Boolean)
  if (!atWork && !(await updaterAtWork())) return null
  const busy = 'RedAmon is installing or removing a Core plugin'
  return { status: 409, code: 'core_plugin_operation', busy, error: `${busy}. You can start this again when it is done.` }
}

/** coreOperationRefusal as a route's answer. */
export async function coreOperationResponse(): Promise<NextResponse | null> {
  const refused = await coreOperationRefusal()
  return refused && NextResponse.json({ error: refused.error, code: refused.code, busy: refused.busy }, { status: refused.status })
}
