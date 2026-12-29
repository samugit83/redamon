/**
 * maintenance.ts for the tests of the doors that start work, whose database double knows nothing of Core
 * plugins: no operation is under way unless the test says `coreOperationRefusal.mockResolvedValue(INSTALLING)`.
 *
 *   vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
 */
import { NextResponse } from 'next/server'
import { vi } from 'vitest'
import type { CoreOperationRefusal } from '../maintenance'

export const INSTALLING: CoreOperationRefusal = {
  status: 409,
  code: 'core_plugin_operation',
  busy: 'RedAmon is installing or removing a Core plugin',
  error: 'RedAmon is installing or removing a Core plugin. You can start this again when it is done.',
}

export const coreOperationRefusal = vi.fn<() => Promise<CoreOperationRefusal | null>>(async () => null)

export async function coreOperationResponse(): Promise<NextResponse | null> {
  const refused = await coreOperationRefusal()
  return refused && NextResponse.json({ error: refused.error, code: refused.code, busy: refused.busy }, { status: refused.status })
}
