'use client'

import {
  QueryClient,
  QueryClientProvider,
  focusManager,
  type DefaultError,
  type DefaultedQueryObserverOptions,
  type QueryClientConfig,
  type QueryKey,
  type QueryObserverOptions,
} from '@tanstack/react-query'
import { useState } from 'react'
import { useProjectWriteSync } from '@/hooks/useProjectWriteSync'
import { useOwnPermissionsSync } from '@/hooks/ownPermissionsSync'
import { STALE_TIME } from '@/lib/queryKeys'

/**
 * Whether a failed read is tried again. A 4xx is the server's answer (signed out, refused, gone)
 * and the same request gets it again, so it is never retried; React Query's default retried it 3
 * times. A 5xx, no answer, or an error with no status (a fetch TypeError, a bare Error) gets one
 * more try. A query that sets its own `retry` keeps it.
 */
export function retryRead(failureCount: number, error: unknown): boolean {
  const status = (error as { status?: unknown } | null)?.status
  if (typeof status === 'number' && status >= 400 && status < 500) return false
  return failureCount < 1
}

/** What the 401 pause reads to learn whether the session is back. */
export const IDENTITY_READ_URL = '/api/auth/me'
/**
 * The shortest gap between two of those reads. The 401 that pauses, and every read that works or
 * return to the tab while paused, asks for one; a route that answers 401 with the session alive
 * would otherwise have each of its polls followed by a read of the session.
 */
export const IDENTITY_READ_GAP_MS = 10_000

type Gate = (query: unknown) => unknown

/**
 * Whom the answers were read as: the account, and the one it acts as (the server's act-as names the
 * person whose data every read returns). Null without an account.
 */
export function sessionIdentity(session: { id?: unknown; actingAs?: { id?: unknown } | null } | null | undefined): string | null {
  if (!session?.id) return null
  const actingAs = session.actingAs?.id
  return actingAs ? `${String(session.id)}>${String(actingAs)}` : String(session.id)
}

type SessionRead = { kind: 'account'; identity: string } | { kind: 'signedOut' } | { kind: 'unknown' }

async function readSession(): Promise<SessionRead> {
  try {
    const res = await fetch(IDENTITY_READ_URL, { cache: 'no-store' })
    if (res.status === 401) return { kind: 'signedOut' }
    if (!res.ok) return { kind: 'unknown' }
    const identity = sessionIdentity(await res.json().catch(() => null))
    return identity ? { kind: 'account', identity } : { kind: 'unknown' }
  } catch {
    return { kind: 'unknown' }
  }
}

/**
 * The app's client. On a 401 from any read it stops the reads nobody asked for (polls, and the
 * refetch on focus or reconnect) until the session reads back: an ended session otherwise
 * collected a 401 from every poller of every open tab forever (SHELL-16). A read the person asks
 * for (a mount, a refetch, an invalidation) still runs, and is how a session that came back shows.
 *
 * The pause ends when an identity read (the one this client makes after a 401, when the tab is
 * shown again, or after any read that worked) names the account the cache was read as, or when an
 * identity change clears the cache. When it names another account, or none, the cache is cleared
 * and the page loaded again instead: a logout in another tab clears only that tab's cache, and a
 * resume would poll as the account signed in since, beside the previous one's rows and providers.
 * The reload leaves where a signed-out browser lands to the middleware and AuthProvider.
 * A poll whose own `refetchInterval` stops on a 401 (useSystemStats) stays stopped: the gate only
 * ever removes an interval, never adds one.
 */
export class AppQueryClient extends QueryClient {
  #paused = false
  #leaving = false
  // Set by AuthProvider; null while no account's answers are known (a pause then resumes for anyone).
  #cacheIdentity: string | null = null
  #reading = false
  #readAgain = false
  #lastReadAt = -Infinity
  #readTimer: ReturnType<typeof setTimeout> | null = null
  // One gate per value, so an unchanged option is the same function render after render.
  #valueGates = new Map<unknown, Gate>()
  #functionGates = new WeakMap<object, Gate>()
  #mounts = 0
  #unsubscribeFocus: (() => void) | null = null

  constructor(config?: QueryClientConfig) {
    super(config)
    this.getQueryCache().subscribe((event) => {
      if (event.type !== 'updated') return
      const { action } = event
      if (action.type === 'error' && (action.error as { status?: unknown } | null)?.status === 401) {
        this.pauseBackgroundReads()
      } else if (action.type === 'success' && !action.manual) {
        this.#readIdentity()
      }
    })
  }

  get backgroundReadsPaused(): boolean {
    return this.#paused
  }

  get cacheIdentity(): string | null {
    return this.#cacheIdentity
  }

  /** The account the cache's answers are read as from now on (`sessionIdentity` of the session shown). */
  setCacheIdentity(identity: string | null): void {
    this.#cacheIdentity = identity
  }

  pauseBackgroundReads(): void {
    if (this.#paused) return
    this.#paused = true
    this.#rearmTimers()
    this.#readIdentity()
  }

  resumeBackgroundReads(): void {
    if (!this.#paused || this.#leaving) return
    this.#paused = false
    this.#readAgain = false
    this.#clearReadTimer()
    this.#rearmTimers()
  }

  override defaultQueryOptions<
    TQueryFnData = unknown,
    TError = DefaultError,
    TData = TQueryFnData,
    TQueryData = TQueryFnData,
    TQueryKey extends QueryKey = QueryKey,
    TPageParam = never,
  >(
    options:
      | QueryObserverOptions<TQueryFnData, TError, TData, TQueryData, TQueryKey, TPageParam>
      | DefaultedQueryObserverOptions<TQueryFnData, TError, TData, TQueryData, TQueryKey>,
  ): DefaultedQueryObserverOptions<TQueryFnData, TError, TData, TQueryData, TQueryKey> {
    const defaulted = super.defaultQueryOptions(options)
    if (options._defaulted) return defaulted
    // A component that renders before the page is gone would build its cleared query again and read
    // it as the session that replaced the cache's.
    if (this.#leaving) return Object.assign(defaulted, { enabled: false })
    // Every query's own options pass here, so the gate reaches a poll that sets its own interval,
    // which a default option could not.
    return Object.assign(defaulted, {
      refetchInterval: this.#gate(defaulted.refetchInterval),
      refetchOnWindowFocus: this.#gate(defaulted.refetchOnWindowFocus),
      refetchOnReconnect: this.#gate(defaulted.refetchOnReconnect),
    })
  }

  override clear(): void {
    super.clear()
    // Act-as and logout clear the cache: whatever the old identity was refused, the new one asks afresh.
    this.resumeBackgroundReads()
  }

  override mount(): void {
    super.mount()
    if (++this.#mounts !== 1) return
    this.#unsubscribeFocus = focusManager.subscribe((focused) => {
      // A sign-in made in another tab shows when this one is looked at again.
      if (focused) this.#readIdentity()
    })
  }

  override unmount(): void {
    super.unmount()
    if (--this.#mounts !== 0) return
    this.#unsubscribeFocus?.()
    this.#unsubscribeFocus = null
    this.#clearReadTimer()
  }

  #gate(value: unknown): unknown {
    if (value === undefined || value === false || value === 0) return value
    const isFunction = typeof value === 'function'
    let gate = isFunction ? this.#functionGates.get(value as object) : this.#valueGates.get(value)
    if (!gate) {
      gate = (query) => {
        if (this.#paused) return false
        return isFunction ? (value as Gate)(query) : value
      }
      if (isFunction) this.#functionGates.set(value as object, gate)
      else this.#valueGates.set(value, gate)
    }
    return gate
  }

  // An observer reads its interval only when its query changes: a pause must stop the polls that
  // have not met a 401 yet, and a resume restart the ones it stopped.
  #rearmTimers(): void {
    for (const query of this.getQueryCache().getAll()) {
      for (const observer of query.observers) observer.setOptions(observer.options)
    }
  }

  #readIdentity(): void {
    if (!this.#paused || this.#leaving) return
    if (this.#reading) {
      // The read in flight may have left before the session came back.
      this.#readAgain = true
      return
    }
    const wait = this.#lastReadAt + IDENTITY_READ_GAP_MS - Date.now()
    if (wait > 0) {
      this.#readTimer ??= setTimeout(() => {
        this.#readTimer = null
        this.#readIdentity()
      }, wait)
      return
    }
    this.#reading = true
    this.#lastReadAt = Date.now()
    void readSession().then((session) => {
      this.#reading = false
      const owner = this.#cacheIdentity
      if (session.kind === 'account' && (owner === null || session.identity === owner)) {
        this.resumeBackgroundReads()
      } else if (owner !== null && session.kind !== 'unknown') {
        this.#leave()
      } else if (this.#readAgain) {
        this.#readAgain = false
        this.#readIdentity()
      }
    })
  }

  // Nothing is read again until the page is gone: the pause stays and every query is disabled.
  #leave(): void {
    this.#leaving = true
    this.#clearReadTimer()
    this.clear()
    window.location.reload()
  }

  #clearReadTimer(): void {
    if (this.#readTimer) clearTimeout(this.#readTimer)
    this.#readTimer = null
  }
}

/** For a session read made elsewhere (AuthProvider's refresh): one that succeeded ends a 401 pause. */
export function resumeBackgroundReads(client: QueryClient | null | undefined): void {
  if (client instanceof AppQueryClient) client.resumeBackgroundReads()
}

/** AuthProvider's session shown: the account a 401 pause may resume for. */
export function setCacheIdentity(client: QueryClient | null | undefined, identity: string | null): void {
  if (client instanceof AppQueryClient) client.setCacheIdentity(identity)
}

/** The app-wide cache subscriptions: project writes reach the row, and a 403 anywhere the person's permissions. */
function CacheSync() {
  useProjectWriteSync()
  useOwnPermissionsSync()
  return null
}

export function QueryProvider({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new AppQueryClient({
        defaultOptions: {
          queries: {
            staleTime: STALE_TIME.project,
            gcTime: 5 * 60 * 1000,
            refetchOnWindowFocus: false,
            retry: retryRead,
          },
        },
      })
  )

  return (
    <QueryClientProvider client={queryClient}>
      <CacheSync />
      {children}
    </QueryClientProvider>
  )
}
