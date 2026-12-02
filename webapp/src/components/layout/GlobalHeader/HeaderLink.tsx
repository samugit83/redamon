'use client'

import { useEffect, useRef, useState, type ComponentProps } from 'react'
import { useLinkStatus } from 'next/link'
import { useRouter } from 'next/navigation'
import { useIsFetching } from '@tanstack/react-query'
import { GuardedLink } from '@/components/GuardedLink'
import { useOptionalAuth } from '@/providers/AuthProvider'
import { useOptionalProject } from '@/providers/ProjectProvider'
import styles from './GlobalHeader.module.css'

type HeaderLinkProps = Omit<ComponentProps<typeof GuardedLink>, 'href' | 'prefetch'> & { href: string }

/**
 * A header link. Next's viewport prefetch is off: about ten of them fired during the boot burst
 * and queued behind the page's own reads on the one Node thread. HeaderPrefetcher warms them once
 * the page has its data; pointing at or focusing a link asks again, which moves it up the queue
 * if it is still waiting.
 */
export function HeaderLink({ href, className, children, onPointerEnter, onFocus, ...rest }: HeaderLinkProps) {
  const router = useRouter()
  return (
    <GuardedLink
      {...rest}
      href={href}
      prefetch={false}
      className={className ? `${className} ${styles.pendingHost}` : styles.pendingHost}
      onPointerEnter={(e) => {
        onPointerEnter?.(e)
        router.prefetch(href)
      }}
      onFocus={(e) => {
        onFocus?.(e)
        router.prefetch(href)
      }}
    >
      {children}
      <PendingMark />
    </GuardedLink>
  )
}

/** Shown under the clicked link until its page commits; useLinkStatus reads the nearest Link. */
function PendingMark() {
  const { pending } = useLinkStatus()
  return <span aria-hidden="true" data-pending={pending || undefined} className={styles.pendingMark} />
}

/** How long a page may keep reads in flight before the header links are warmed anyway. */
export const PREFETCH_PATIENCE_MS = 10_000
/** Where requestIdleCallback is missing (Safari), how long after the page settled. */
export const IDLE_FALLBACK_MS = 1_000

function whenIdle(run: () => void): () => void {
  if (typeof window.requestIdleCallback === 'function') {
    const id = window.requestIdleCallback(run, { timeout: 5_000 })
    return () => window.cancelIdleCallback(id)
  }
  const id = window.setTimeout(run, IDLE_FALLBACK_MS)
  return () => window.clearTimeout(id)
}

/**
 * Warms every header route once, so a click paints its loading.tsx at once: after the session
 * and the project are read and the page's React Query reads have settled (or PREFETCH_PATIENCE_MS
 * went by), in one idle callback. A route that appears later (Ops Config once a project is
 * chosen) is warmed at the next settled moment. Renders nothing; it lives apart from the header
 * so the fetch counter re-renders only this.
 */
export function HeaderPrefetcher({ hrefs }: { hrefs: readonly string[] }) {
  const router = useRouter()
  const signedIn = !!useOptionalAuth()?.user
  const projectLoading = useOptionalProject()?.isLoading ?? false
  const ready = signedIn && !projectLoading
  const fetching = useIsFetching()
  const [overdue, setOverdue] = useState(false)
  const warmed = useRef(new Set<string>())
  const key = hrefs.join('\n')

  useEffect(() => {
    if (!ready) return
    const id = window.setTimeout(() => setOverdue(true), PREFETCH_PATIENCE_MS)
    return () => window.clearTimeout(id)
  }, [ready])

  useEffect(() => {
    if (!ready || (fetching > 0 && !overdue)) return
    const todo = key.split('\n').filter((h) => h && !warmed.current.has(h))
    if (todo.length === 0) return
    return whenIdle(() => {
      for (const href of todo) {
        warmed.current.add(href)
        router.prefetch(href)
      }
    })
  }, [ready, fetching, overdue, key, router])

  return null
}
