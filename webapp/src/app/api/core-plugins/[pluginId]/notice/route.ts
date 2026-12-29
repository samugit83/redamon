import { NextResponse, type NextRequest } from 'next/server'
import { z } from 'zod'
import { routeNotFound } from '@/lib/authz/accountStatus'
import { MARKS, recordMark } from '@/lib/corePlugins/noticeMarks'
import { corePluginId } from '@/lib/corePlugins/schemas/fields'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { withRouteErrors } from '@/lib/routeErrors'
import { requireSession } from '@/lib/session'

/** POST /api/core-plugins/[pluginId]/notice `{mark}`: what the signed-in person closed or put off (noticeMarks.ts). */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.strictObject({ mark: z.enum(MARKS) })

export const POST = withRouteErrors('Could not keep your choice', async (request: NextRequest, { params }: { params: Promise<{ pluginId: string }> }) => {
  const session = await requireSession()
  if (session instanceof NextResponse) return session
  if (!sameOrigin(request)) return crossOriginResponse(request)
  const parsed = await readJsonBody(request)
  if (parsed instanceof NextResponse) return parsed
  const asked = body.safeParse(parsed.body)
  if (!asked.success) return NextResponse.json({ error: 'There is no such choice.', code: 'invalid_request' }, { status: 400 })
  const pluginId = corePluginId.safeParse((await params).pluginId)
  if (!pluginId.success || !(await recordMark(session.userId, pluginId.data, asked.data.mark))) return routeNotFound()
  return new NextResponse(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })
})
