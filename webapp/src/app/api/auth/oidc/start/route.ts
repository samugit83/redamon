import { NextResponse } from 'next/server'
import { oidcConfig } from '@/lib/oidcConfig'
import { oidcFinish, oidcStart } from '@/lib/oidcFlow'
import { safeErrorCode } from '@/lib/routeErrors'

export async function GET() {
  const settings = oidcConfig()
  if (!settings) return new NextResponse(null, { status: 404 })
  try {
    return await oidcStart(settings)
  } catch (error) {
    console.warn(`[oidc] authorization start failed: ${safeErrorCode(error)}`)
    return oidcFinish(settings, false)
  }
}
