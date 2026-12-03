'use client'

import { useEffect, useRef, useState, type ComponentProps } from 'react'
import { useLinkStatus } from 'next/link'
import { useRouter } from 'next/navigation'
import { PrefetchKind } from 'next/dist/client/components/router-reducer/router-reducer-types'
import { GuardedLink } from '@/components/GuardedLink'
import { useOptionalAuth } from '@/providers/AuthProvider'
import { useOptionalProject } from '@/providers/ProjectProvider'
import styles from './GlobalHeader.module.css'

type HeaderLinkProps = Omit<ComponentProps<typeof GuardedLink>, 'href' | 'prefetch'> & { href: string }

/**
 * The whole route, page included, not only down to its loading.tsx (Next's default). Every page
 * here is a client shell with no server data, so the full payload costs the server about what the
 * loading part does; and a click on a fully prefetched route commits the page itself, where one
 * prefetched only to its loading.tsx commits the skeleton first, which React then keeps on screen
 * for at least 300 ms however soon the page arrives.
 */
const WHOLE_ROUTE = { kind: PrefetchKind.FULL }

/**
 * A header link. Next's viewport prefetch is off: about ten of them fired during the boot burst
 * and queued behind the page's own reads on the one Node thread. HeaderPrefetcher warms them once
 * the page is under way; pointing at or focusing a link asks again, which moves it up the queue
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
        router.prefetch(href, WHOLE_ROUTE)
      }}
      onFocus={(e) => {
        onFocus?.(e)
        router.prefetch(href, WHOLE_ROUTE)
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

/**
 * When the header links are warmed: this long after the session and project are read, whatever
 * the page still reads. Not when the page's reads settle: /graph keeps its unseen counts in flight
 * for about 5 s, and a click made before the warm-up waits for the destination's RSC. Not sooner:
 * a whole-route prefetch also fetches each page's JS, and sent as the shell's reads settled it
 * landed on the page's own first render (/account's reads 60 ms later, LCP 110 ms later).
 */
export const PREFETCH_DELAY_MS = 1_500
/** Where requestIdleCallback is missing (Safari), how long after PREFETCH_DELAY_MS. */
export const IDLE_FALLBACK_MS = 1_000
/** The longest the warm-up waits for an idle moment: /graph's 3D loop leaves few. */
export const IDLE_TIMEOUT_MS = 1_000

function whenIdle(run: () => void): () => void {
  if (typeof window.requestIdleCallback === 'function') {
    const id = window.requestIdleCallback(run, { timeout: IDLE_TIMEOUT_MS })
    return () => window.cancelIdleCallback(id)
  }
  const id = window.setTimeout(run, IDLE_FALLBACK_MS)
  return () => window.clearTimeout(id)
}

/**
 * Warms every header route once, so a click paints the page at once: PREFETCH_DELAY_MS after the
 * session and the project are read, in one idle callback. A route that appears later (Ops Config
 * once a project is chosen) is warmed in the next idle callback. Renders nothing.
 */
export function HeaderPrefetcher({ hrefs }: { hrefs: readonly string[] }) {
  const router = useRouter()
  const signedIn = !!useOptionalAuth()?.user
  const projectLoading = useOptionalProject()?.isLoading ?? false
  const ready = signedIn && !projectLoading
  const [due, setDue] = useState(false)
  const warmed = useRef(new Set<string>())
  const key = hrefs.join('\n')

  useEffect(() => {
    if (!ready) return
    const id = window.setTimeout(() => setDue(true), PREFETCH_DELAY_MS)
    return () => window.clearTimeout(id)
  }, [ready])

  useEffect(() => {
    if (!ready || !due) return
    const todo = key.split('\n').filter((h) => h && !warmed.current.has(h))
    if (todo.length === 0) return
    return whenIdle(() => {
      for (const href of todo) {
        warmed.current.add(href)
        router.prefetch(href, WHOLE_ROUTE)
      }
    })
  }, [ready, due, key, router])

  return null
}
