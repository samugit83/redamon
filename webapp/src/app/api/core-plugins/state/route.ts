import { NextResponse } from 'next/server'
import { readCoreState } from '@/lib/corePlugins/coreState'
import { withRouteErrors } from '@/lib/routeErrors'
import { requireSession } from '@/lib/session'

/** GET /api/core-plugins/state: the installed Core plugins and what this person is told about access (coreState.ts). */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const GET = withRouteErrors('Could not read the state of the plugins', async () => {
  const session = await requireSession()
  if (session instanceof NextResponse) return session
  return NextResponse.json(await readCoreState(session.userId), { headers: { 'Cache-Control': 'private, no-store' } })
})
