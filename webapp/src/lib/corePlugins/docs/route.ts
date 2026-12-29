import { NextResponse } from 'next/server'
import { withRouteErrors } from '@/lib/routeErrors'
import { requireSession } from '@/lib/session'

/**
 * The three docs routes: for everyone who is signed in, whatever the state of the plugin's access,
 * and with no project in them. Whatever is not there gives one answer, so none says which part of an
 * address was wrong.
 */
type Params = Record<string, string>

export function docsRoute<P extends Params>(answer: (params: P) => Promise<Response | null>) {
  return withRouteErrors('Could not read the documentation', async (_request: Request, { params }: { params: Promise<P> }) => {
    const session = await requireSession()
    if (session instanceof NextResponse) return session
    return (await answer(await params)) ?? NextResponse.json({ error: 'Not found' }, { status: 404, headers: PRIVATE })
  })
}

export const PRIVATE = { 'Cache-Control': 'private, no-store' }
