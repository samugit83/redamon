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

async function sessionIsLive(): Promise<boolean> {
  try {
    const res = await fetch(IDENTITY_READ_URL, { cache: 'no-store' })
    if (!res.ok) return false
    const body = await res.json().catch(() => null)
    return !!(body as { id?: unknown } | null)?.id
  } catch {
    return false
  }
}

/**
 * The app's client. On a 401 from any read it stops the reads nobody asked for (polls, and the
 * refetch on focus or reconnect) until the session reads back: an ended session otherwise
 * collected a 401 from every poller of every open tab forever (SHELL-16). A read the person asks
 * for (a mount, a refetch, an invalidation) still runs, and is how a session that came back shows.
 *
 * The pause ends when an identity read succeeds (the one this client makes after a 401, when the
 * tab is shown again, or after any read that worked) or when an identity change clears the cache.
 * A poll whose own `refetchInterval` stops on a 401 (useSystemStats) stays stopped: the gate only
 * ever removes an interval, never adds one.
 */
export class AppQueryClient extends QueryClient {
  #paused = false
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

  pauseBackgroundReads(): void {
    if (this.#paused) return
    this.#paused = true
    this.#rearmTimers()
    this.#readIdentity()
  }

  resumeBackgroundReads(): void {
    if (!this.#paused) return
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
    if (!this.#paused) return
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
    void sessionIsLive().then((live) => {
      this.#reading = false
      if (live) {
        this.resumeBackgroundReads()
      } else if (this.#readAgain) {
        this.#readAgain = false
        this.#readIdentity()
      }
    })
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
