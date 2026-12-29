'use client'

import { useContext, useState, useEffect, useCallback, useMemo, useRef, ReactNode } from 'react'
import { QueryClientContext } from '@tanstack/react-query'
import { type ApiError, readApiError, toApiError } from '@/lib/apiError'
import { readRetryingNoAnswer } from '@/lib/noAnswerRetry'
import type { PermissionId } from '@/lib/authz/permissions'
import type { RbacFlags } from '@/lib/authz/flags'
import type { SharingInForce } from '@/lib/authz/sharingPolicy'
import { forgetActAsPick } from '@/lib/actAsPick'
import { AuthContext } from './authContext'
import { sessionIdentity, setCacheIdentity } from './QueryProvider'

/** The instance's Root as the header's Root banner shows it (identity switch on). */
export interface RootNotice {
  email: string
  /** Confirmed by the install, the host or a transfer; an automatic choice is not. */
  confirmed: boolean
  /** When an unconfirmed Root was chosen (ISO), null when unknown or confirmed. */
  chosenAt: string | null
}

/** What the header's admin banners show; /api/auth/me sends it to admins only. */
export interface AdminNotices {
  compat: boolean
  /** Null when the count could not be read: no review banner then. */
  legacyGrantsPending: number | null
  /** Present (true) only while RBAC_IDENTITY_ENABLED is on: disable and sign-out are offered. */
  identity?: true
  /** Identity switch on: the Root, null when the instance has none; absent when off or unread. */
  root?: RootNotice | null
  /** The ids of the development keys this RedAmon trusts for Core plugins; absent when it trusts none. */
  coreDevKeys?: string[]
}

/** Whom an admin is acting as (permissions switch on, step 3.14): the banner and the switcher read it. */
export interface ActingAsView {
  id: string
  name: string
  email: string
  accountType: 'root' | 'admin' | 'member'
  reason: string | null
  /** When the impersonation ends (ISO); null for a cookie that carries no expiry. */
  endsAt: string | null
}

/** What the act-as dialog offers: the instance's longest impersonation and whether it needs a reason. */
export interface ImpersonationLimits {
  maxMinutes: number
  reasonRequired: boolean
}

export interface AuthUser {
  id: string
  name: string
  email: string
  role: 'admin' | 'standard'
  /** Identity switch on: root, admin or member; absent when off. */
  accountType?: 'root' | 'admin' | 'member'
  /**
   * What the person may use now, in registry order (step 3.12): under act-as what the admin may use
   * while acting. Null when the server could not resolve it; absent in the login answer.
   */
  capabilities?: PermissionId[] | null
  /** The RBAC switch states (every account). */
  flags?: RbacFlags
  /**
   * RBAC_SHARING_ENABLED on: whether sharing is in force (the switch and the instance policy) and
   * the highest level a share may be granted at now; null when it could not be read. Absent off.
   */
  sharing?: SharingInForce | null
  /**
   * Administrator accounts with RBAC_PERMISSIONS_ENABLED on: the account the admin acts as, null when
   * none. Absent otherwise (the act-as cookie then follows the browser's remembered choice).
   */
  actingAs?: ActingAsView | null
  /** Administrator accounts with the permissions switch on; null when it could not be read. */
  impersonation?: ImpersonationLimits | null
  rbac?: AdminNotices
}

export interface AuthContextValue {
  user: AuthUser | null
  isLoading: boolean
  /** `user.capabilities` as a set; empty until read, and when the server could not resolve it. */
  capabilities: ReadonlySet<PermissionId>
  flags: Readonly<RbacFlags> | null
  /**
   * Why the session could not be read when the cause was not "signed out": a
   * 5xx (database down) or no answer after the retries (lib/noAnswerRetry). Null
   * for a 401, which is a plain sign-out.
   */
  sessionError: ApiError | null
  login: (email: string, password: string) => Promise<{ error?: string }>
  logout: () => Promise<void>
  /**
   * Reads /api/auth/me again, after a change of what the person may use: an act-as switch changes
   * the capabilities. A failed read keeps what was shown.
   */
  refresh: () => Promise<void>
}

/** Pages a signed-out browser may stay on: the middleware's public pages (`/invite`: step 2.9). */
const SIGNED_OUT_PAGES = ['/login', '/invite']

function onSignedOutPage(pathname: string): boolean {
  return SIGNED_OUT_PAGES.some(p => pathname === p || pathname.startsWith(p + '/'))
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [sessionError, setSessionError] = useState<ApiError | null>(null)
  const hydrated = useRef(false)
  const mounted = useRef(false)
  const queryClient = useContext(QueryClientContext)
  // Each read of the session takes a number, and only the latest one started sets the user: after two
  // quick act-as switches the first switch's answer, landing last, must not show the wrong account.
  const sessionReads = useRef(0)
  // The session as last shown: an answer that changes nothing re-renders no useAuth or useCan reader.
  const shownUser = useRef('null')
  const showUser = useCallback((next: AuthUser | null) => {
    // A 401 pause resumes only for this account: the cache is read as whom the page shows.
    setCacheIdentity(queryClient, sessionIdentity(next))
    const json = JSON.stringify(next)
    if (json === shownUser.current) return
    shownUser.current = json
    setUser(next)
  }, [queryClient])

  // Hydrate session once on mount. A read that gets no answer is tried again (bounded) while the
  // page keeps loading; only then does it become the session error. An unmount stops the tries;
  // StrictMode's remount finds the read already started and lets it go on.
  useEffect(() => {
    mounted.current = true
    const unmount = () => { mounted.current = false }
    if (hydrated.current) return unmount
    hydrated.current = true
    const mine = ++sessionReads.current

    readRetryingNoAnswer<AuthUser>('/api/auth/me', undefined, { keepTrying: () => mounted.current })
      .then(async ({ res, body }) => {
        if (res.ok) return body
        if (res.status >= 500) setSessionError(await readApiError(res, 'Could not read your session'))
        // The middleware checks only the cookie's signature, so a revoked, disabled or
        // deleted account still loads pages while every API answers 401: go to sign-in
        // rather than leave a signed-in shell that can do nothing. Only a session the identity
        // switch ended says so; a bare 401 (switch off) leaves the page as before the switch.
        if (res.status === 401 && !onSignedOutPage(window.location.pathname)) {
          const body = await res.json().catch(() => null)
          if (body?.code === 'session_ended') {
            // Whom this browser acted as must not resume at the next sign-in, whoever it is.
            forgetActAsPick()
            window.location.replace('/login')
          }
        }
        return null
      })
      .then(data => {
        if (data?.id && mine === sessionReads.current) showUser(data)
      })
      .catch(err => setSessionError(toApiError(err, 'Could not read your session')))
      .finally(() => setIsLoading(false))
    return unmount
  }, [showUser])

  const refresh = useCallback(async () => {
    const mine = ++sessionReads.current
    try {
      const res = await fetch('/api/auth/me', { cache: 'no-store' })
      if (!res.ok || mine !== sessionReads.current) return
      const data = await res.json()
      if (data?.id && mine === sessionReads.current) showUser(data)
    } catch {
      // The next page load reads the session again; what is shown stays until then.
    }
  }, [showUser])

  const login = useCallback(async (email: string, password: string) => {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    })

    if (!res.ok) {
      return { error: (await readApiError(res, 'Login failed')).message }
    }

    const data = await res.json()
    ++sessionReads.current
    showUser(data)
    // The login answer carries the account, not what it may use.
    await refresh()
    return {}
  }, [refresh, showUser])

  const identityOn = user?.flags?.identity === true || user?.flags?.permissions === true
  const logout = useCallback(async () => {
    // The logout route ends the act-as cookie so it cannot resume at the next sign-in; with identity
    // on the browser's remembered pick goes too (review of step 3.16c). Off: kept, as before (DV-30).
    if (identityOn) forgetActAsPick()
    await fetch('/api/auth/logout', { method: 'POST' })
    ++sessionReads.current
    showUser(null)
    // Nothing the signed-out account read stays in memory while the sign-in page loads. The full load
    // of /login that follows is the refresh: it drops the client router's cache and the server tree.
    queryClient?.clear()
    window.location.href = '/login'
  }, [identityOn, showUser, queryClient])

  const capabilities = useMemo(() => new Set<PermissionId>(user?.capabilities ?? []), [user])

  const value = useMemo<AuthContextValue>(() => ({
    user,
    isLoading,
    capabilities,
    flags: user?.flags ?? null,
    sessionError,
    login,
    logout,
    refresh,
  }), [user, isLoading, capabilities, sessionError, login, logout, refresh])

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

/** The auth context, or null outside an AuthProvider (a component also rendered alone). */
export function useOptionalAuth(): AuthContextValue | null {
  return useContext(AuthContext)
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider')
  }
  return context
}
