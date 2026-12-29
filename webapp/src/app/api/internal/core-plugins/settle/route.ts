import { NextRequest, NextResponse } from 'next/server'
import { settleCoreOperations } from '@/lib/corePlugins/operation'
import { isInternalRequest } from '@/lib/session'

/**
 * POST /api/internal/core-plugins/settle: records what `./redamon.sh core-plugin apply`, `dev-install`
 * and `remove` did. reconcile() does it too, but only every few minutes: a plugin removed and installed
 * again in between would leave no trace in the audit log. Master internal key only, checked here (the
 * middleware allowlist is not the control).
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function POST(request: NextRequest) {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized', code: 'unauthorized' }, { status: 401 })
  await settleCoreOperations()
  return NextResponse.json({ ok: true }, { headers: { 'Cache-Control': 'no-store' } })
}
