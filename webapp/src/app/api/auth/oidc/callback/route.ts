import { NextResponse, type NextRequest } from 'next/server'
import { writeAudit } from '@/lib/audit'
import { recordSignIn } from '@/lib/authz/accountEmail'
import { resolveOidcAccount } from '@/lib/authz/oidcAccounts'
import { invalidatePrincipal } from '@/lib/authz/principal'
import { issueLoginToken } from '@/lib/authz/sessionLifetime'
import { setLoginCookie } from '@/lib/loginCookie'
import { oidcConfig } from '@/lib/oidcConfig'
import { oidcClaims, oidcFinish } from '@/lib/oidcFlow'
import { getClientMeta } from '@/lib/requestMeta'
import { safeErrorCode } from '@/lib/routeErrors'

export async function GET(request: NextRequest) {
  const settings = oidcConfig()
  if (!settings) return new NextResponse(null, { status: 404 })
  try {
    const claims = await oidcClaims(request, settings)
    const user = claims && await resolveOidcAccount(claims)
    if (!user) return oidcFinish(settings, false)

    const meta = getClientMeta(request)
    invalidatePrincipal(user.id)
    const { token, maxAge } = await issueLoginToken(user, { device: { meta } })
    await recordSignIn(user.id)
    await writeAudit({
      actorId: user.id, action: 'auth.login.success', targetType: 'user', targetId: user.id,
      after: { method: 'oidc', ip: meta.ip, ipTrusted: meta.ipTrusted, userAgent: meta.userAgent },
    })
    const response = oidcFinish(settings, true)
    // The registered public origin, not the proxy's internal HTTP hop, determines security here.
    setLoginCookie(response, request, token, maxAge, { secure: !settings.local })
    return response
  } catch (error) {
    console.warn(`[oidc] sign-in failed: ${safeErrorCode(error)}`)
    return oidcFinish(settings, false)
  }
}
