import { afterEach, describe, expect, test, vi } from 'vitest'
import { NextRequest } from 'next/server'
import { setFlagsForTests } from './flags'
import { oidcConfig } from '@/lib/oidcConfig'
import { GET as start } from '@/app/api/auth/oidc/start/route'
import { GET as callback } from '@/app/api/auth/oidc/callback/route'

const { discovery, resolveAccount } = vi.hoisted(() => ({ discovery: vi.fn(), resolveAccount: vi.fn() }))
vi.mock('openid-client', () => ({ discovery }))
vi.mock('./oidcAccounts', () => ({ resolveOidcAccount: resolveAccount }))

function configure() {
  vi.stubEnv('OIDC_ISSUER', 'https://idp.example.test/realms/redamon')
  vi.stubEnv('OIDC_BASE_URL', 'https://redamon.example.test')
  vi.stubEnv('OIDC_CLIENT_ID', 'client-test')
  vi.stubEnv('OIDC_CLIENT_SECRET', 'test-only')
  vi.stubEnv('OIDC_CLIENT_AUTH_METHOD', 'client_secret_basic')
}

afterEach(() => {
  vi.unstubAllEnvs()
  setFlagsForTests(null)
})

describe('OIDC is opt-in and requires the identity switch', () => {
  test.each([{ identity: true }, { oidc: true }])('refuses both endpoints before discovery or account reads: %j', async flags => {
    configure()
    setFlagsForTests(flags)
    expect(oidcConfig()).toBeNull()
    expect((await start()).status).toBe(404)
    const response = await callback(new NextRequest('https://redamon.example.test/api/auth/oidc/callback'))
    expect(response.status).toBe(404)
    expect(response.cookies.getAll()).toEqual([])
    expect(discovery).not.toHaveBeenCalled()
    expect(resolveAccount).not.toHaveBeenCalled()
  })

  test('accepts a configured HTTPS origin but does not allow remote plaintext', () => {
    configure()
    setFlagsForTests({ identity: true, oidc: true })
    expect(oidcConfig()?.appUrl.origin).toBe('https://redamon.example.test')
    vi.stubEnv('OIDC_ISSUER', 'http://idp.example.test')
    expect(oidcConfig()).toBeNull()
  })
})
