import * as client from 'openid-client'
import { NextResponse, type NextRequest } from 'next/server'
import { isLoopbackHttp, OIDC_CALLBACK_PATH, type OidcSettings } from './oidcConfig'

type Transaction = { state: string; nonce: string; verifier: string }
const OPAQUE = /^[A-Za-z0-9_-]{43,128}$/

async function discover(settings: OidcSettings) {
  const auth = settings.authMethod === 'client_secret_post'
    ? client.ClientSecretPost(settings.clientSecret)
    : client.ClientSecretBasic(settings.clientSecret)
  const config = await client.discovery(settings.issuerUrl, settings.clientId, undefined, auth, {
    timeout: 5,
    execute: settings.local
      ? [client.allowInsecureRequests, client.enableNonRepudiationChecks]
      : [client.enableNonRepudiationChecks],
  })
  const { authorization_endpoint, token_endpoint, jwks_uri } = config.serverMetadata()
  for (const endpoint of [authorization_endpoint, token_endpoint, jwks_uri]) {
    if (!endpoint) throw new Error('Incomplete OIDC provider metadata')
    const url = new URL(endpoint)
    if (url.protocol !== 'https:' && !(settings.local && isLoopbackHttp(url))) {
      throw new Error('Insecure OIDC endpoint')
    }
  }
  return config
}

function cookieName(settings: OidcSettings) {
  return settings.local ? 'redamon-oidc-local' : '__Host-redamon-oidc'
}

function setTransaction(response: NextResponse, settings: OidcSettings, value: string, maxAge: number) {
  // Lax sends the cookie on the provider's top-level GET redirect, not on a cross-site POST.
  response.cookies.set(cookieName(settings), value, {
    httpOnly: true, secure: !settings.local, sameSite: 'lax', path: '/', maxAge,
  })
}

function redirect(url: URL) {
  const response = NextResponse.redirect(url, 303)
  response.headers.set('Cache-Control', 'no-store')
  response.headers.set('Referrer-Policy', 'no-referrer')
  return response
}

export function oidcFinish(settings: OidcSettings, success: boolean) {
  const response = redirect(new URL(success ? '/graph' : '/login?sso=failed', settings.appUrl))
  setTransaction(response, settings, '', 0)
  return response
}

export async function oidcStart(settings: OidcSettings) {
  const config = await discover(settings)
  const transaction: Transaction = {
    state: client.randomState(),
    nonce: client.randomNonce(),
    verifier: client.randomPKCECodeVerifier(),
  }
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: new URL(OIDC_CALLBACK_PATH, settings.appUrl).href,
    response_mode: 'query',
    scope: 'openid email profile',
    code_challenge_method: 'S256',
    code_challenge: await client.calculatePKCECodeChallenge(transaction.verifier),
    state: transaction.state,
    nonce: transaction.nonce,
  })
  const response = redirect(url)
  setTransaction(response, settings, JSON.stringify(transaction), 300)
  return response
}

export async function oidcClaims(request: NextRequest, settings: OidcSettings) {
  const raw = request.cookies.get(cookieName(settings))?.value
  if (!raw || raw.length > 512) return null
  const tx = JSON.parse(raw) as Partial<Transaction> | null
  if (!tx || ![tx.state, tx.nonce, tx.verifier].every(v => typeof v === 'string' && OPAQUE.test(v))) return null

  // Never let a Host or forwarded header choose the token request's redirect URI.
  const callback = new URL(OIDC_CALLBACK_PATH, settings.appUrl)
  callback.search = request.nextUrl.search
  if (callback.searchParams.get('state') !== tx.state || !callback.searchParams.has('code')) return null
  const tokens = await client.authorizationCodeGrant(await discover(settings), callback, {
    expectedState: tx.state,
    expectedNonce: tx.nonce,
    pkceCodeVerifier: tx.verifier,
    idTokenExpected: true,
  })
  const claims = tokens.claims()
  return claims?.iss === settings.issuer && claims.sub && claims.sub.length <= 255 ? claims : null
}
