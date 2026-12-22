import { oidcConfig } from '@/lib/oidcConfig'
import LoginForm from './LoginForm'

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ sso?: string | string[] }> }) {
  const { sso } = await searchParams
  const ssoEnabled = Boolean(oidcConfig())
  const ssoFailed = ssoEnabled && sso === 'failed'
  return <LoginForm ssoEnabled={ssoEnabled} ssoFailed={ssoFailed} />
}
