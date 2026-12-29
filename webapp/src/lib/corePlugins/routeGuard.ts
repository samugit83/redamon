import { NextResponse, type NextRequest } from 'next/server'
import type { z } from 'zod'
import { routeNotFound } from '@/lib/authz/accountStatus'
import { rbacFlags } from '@/lib/authz/flags'
import { rootOnlyRefusal, rootStanding } from '@/lib/authz/rootPowers'
import { readJsonBody } from '@/lib/jsonBody'
import { crossOriginResponse, sameOrigin } from '@/lib/plugins/sameOrigin'
import { withRouteErrors } from '@/lib/routeErrors'
import { requireSession } from '@/lib/session'
import { coreRefusal } from './refusals'
import { proveRootPower, type RootProof } from './rootProof'
import { corePluginId } from './schemas/fields'

/**
 * The guard of every route that installs, updates or removes a Core plugin, or stores its access key,
 * in one order: identity switched on, a session read fresh, the same origin, a JSON body, not acting as
 * someone, the confirmed Root, and Root's own password (`stepUpPassword`). Only then is anything of the
 * request read. A Core plugin runs with full access to the server, so no permission stands in for Root.
 */
const NO_STORE = { 'Cache-Control': 'no-store' }
const ROOT_ONLY = 'Only Root manages Core plugins.'

export const coreAnswer = (value: object, status = 200) => NextResponse.json(value, { status, headers: NO_STORE })

/** Next gives a route whose address has no part to fill in no `params` at all. */
type Context = { params?: Promise<Record<string, string>> }

/** The plugin a route's address names, or null in a route without one. A name no plugin can have is a 404. */
async function pluginOf({ params }: Context): Promise<string | null | undefined> {
  const pluginId = (await params)?.pluginId
  return pluginId === undefined ? null : corePluginId.safeParse(pluginId).data
}

async function guarded(run: () => Promise<object>, status: number): Promise<NextResponse> {
  try {
    return coreAnswer(await run(), status)
  } catch (e) {
    const refused = coreRefusal(e)
    if (!refused) throw e
    const { status: code, ...body } = refused
    return coreAnswer(body, code)
  }
}

interface Operation<B> {
  proof: RootProof
  body: B
  pluginId: string
}

/** A POST that changes something. `run` spends the proof; what it answers is sent with `status`. */
export function coreOperation<B>(what: string, body: z.ZodType<B>, run: (asked: Operation<B>) => Promise<object>, status = 200) {
  return withRouteErrors(`Could not ${what}`, async (request: NextRequest, context: Context) => {
    if (!rbacFlags().identity) return routeNotFound()
    const session = await requireSession({ fresh: true })
    if (session instanceof NextResponse) return session
    if (!sameOrigin(request)) return crossOriginResponse(request)
    const parsed = await readJsonBody(request)
    if (parsed instanceof NextResponse) return parsed
    const { stepUpPassword, ...sent } = parsed.body
    const proof = await proveRootPower(request, session, stepUpPassword)
    if (proof instanceof NextResponse) return proof
    const pluginId = await pluginOf(context)
    if (pluginId === undefined) return routeNotFound()
    const asked = body.safeParse(sent)
    // Without zod's message, which could quote what was sent.
    if (!asked.success) return coreAnswer({ error: `The request to ${what} is not complete.`, code: 'invalid_request' }, 400)
    return guarded(() => run({ proof, body: asked.data, pluginId: pluginId ?? '' }), status)
  })
}

/** A GET for the confirmed Root alone, without a password: it changes nothing. */
export function coreRead(what: string, run: (asked: { pluginId: string }) => Promise<object>) {
  return withRouteErrors(`Could not ${what}`, async (_request: NextRequest, context: Context) => {
    if (!rbacFlags().identity) return routeNotFound()
    const session = await requireSession({ fresh: true })
    if (session instanceof NextResponse) return session
    const standing = await rootStanding(session.userId)
    if (standing !== 'confirmed') return rootOnlyRefusal(standing, ROOT_ONLY)
    const pluginId = await pluginOf(context)
    if (pluginId === undefined) return routeNotFound()
    return guarded(() => run({ pluginId: pluginId ?? '' }), 200)
  })
}
