'use client'

import { useQuery } from '@tanstack/react-query'
import type { PasswordPolicy } from '@/lib/authz/passwordPolicy'
import { fetchJson } from '@/lib/apiError'
import { queryClass, staticKeys } from '@/lib/queryKeys'

export interface PasswordPolicyView extends PasswordPolicy {
  /** The sentence shown beside a password field. */
  description: string
}

function policyOf(data: unknown): PasswordPolicyView | null {
  const body = data as { minLength?: unknown; rules?: unknown; description?: unknown } | null
  if (!body || typeof body.minLength !== 'number') return null
  return { minLength: body.minLength, rules: body.rules === true, description: String(body.description ?? '') }
}

/**
 * The password policy in force (GET /api/auth/password-policy), or null while it loads and
 * when there is none. `identityOn` is the identity switch as /api/auth/me reports it (`flags`):
 * off, the route answers 404, which the browser logs as an error on every page load, so it is not
 * asked and the forms keep Phase 1's floor with no policy text. The server applies the policy
 * whatever this says.
 *
 * One query for every form that shows it (X-2), read again on each mount (the Slow class): an
 * administrator's save in this tab invalidates it, one made elsewhere shows at the next mount.
 */
export function usePasswordPolicy(identityOn: boolean): PasswordPolicyView | null {
  const read = useQuery({
    queryKey: staticKeys.passwordPolicy(),
    queryFn: ({ signal }) => fetchJson<unknown>('/api/auth/password-policy', { signal }, 'Could not read the password policy'),
    select: policyOf,
    enabled: identityOn,
    ...queryClass.slow,
  })
  return identityOn ? read.data ?? null : null
}
