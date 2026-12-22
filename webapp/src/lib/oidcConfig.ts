import { rbacFlags } from '@/lib/authz/flags'

export const OIDC_CALLBACK_PATH = '/api/auth/oidc/callback'

export function isLoopbackHttp(url: URL): boolean {
  return url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
}

export function oidcConfig() {
  if (!rbacFlags().oidc) return null
  const issuer = process.env.OIDC_ISSUER?.trim()
  const clientId = process.env.OIDC_CLIENT_ID?.trim()
  const clientSecret = process.env.OIDC_CLIENT_SECRET
  const baseUrl = process.env.OIDC_BASE_URL?.trim()
  const authMethod = process.env.OIDC_CLIENT_AUTH_METHOD || 'client_secret_basic'
  if (!issuer || !clientId || !clientSecret || !baseUrl) return null
  if (authMethod !== 'client_secret_basic' && authMethod !== 'client_secret_post') return null

  try {
    const issuerUrl = new URL(issuer)
    const appUrl = new URL(baseUrl)
    const local = process.env.NODE_ENV === 'development' && isLoopbackHttp(issuerUrl) && isLoopbackHttp(appUrl)
    if (!local && (issuerUrl.protocol !== 'https:' || appUrl.protocol !== 'https:')) return null
    if ([issuerUrl, appUrl].some(url => url.username || url.password || url.search || url.hash)) return null
    if (appUrl.pathname !== '/') return null
    return { issuer, issuerUrl, appUrl, clientId, clientSecret, authMethod, local }
  } catch {
    return null
  }
}

export type OidcSettings = NonNullable<ReturnType<typeof oidcConfig>>
