'use client'

import { useEffect, useState } from 'react'
import dynamic from 'next/dynamic'
import { retryImport } from './lazyChunk'
import type { AIAssistantDrawerProps } from './types'

// The drawer, its markdown, highlighter and styles are a chunk of their own (P1-6): /graph loads it
// when the drawer is first needed, not with the page. One loader, so a prefetch and the mount ask for
// the same chunk.
const loadAgentDrawer = () => import('./AgentDrawer')
const AgentDrawerChunk = dynamic(
  () => retryImport(loadAgentDrawer).then((m) => m.AgentDrawer),
  { ssr: false },
)

let prefetching: Promise<unknown> | null = null

/**
 * Fetches the drawer's chunk ahead of its first open, so the click does not wait for it. The code
 * only: nothing mounts, reads or opens a socket until the drawer does. Asked once per page; a failed
 * fetch is left to the open, whose load tries again.
 */
export function prefetchAgentDrawer(): void {
  prefetching ??= loadAgentDrawer().catch(() => {
    prefetching = null
  })
}

/** Where requestIdleCallback is missing (Safari): long enough for the graph's first render to go first. */
const IDLE_FALLBACK_MS = 1_500
/** The longest an idle prefetch waits behind a page that never goes idle (the 3D loop). */
const IDLE_TIMEOUT_MS = 5_000

/**
 * Prefetches the drawer's chunk once the page is idle after `ready` (the graph read has answered), so
 * it never competes with the page's own first reads.
 */
export function usePrefetchAgentDrawerWhenIdle(ready: boolean): void {
  useEffect(() => {
    if (!ready) return
    if (typeof window.requestIdleCallback === 'function') {
      const id = window.requestIdleCallback(prefetchAgentDrawer, { timeout: IDLE_TIMEOUT_MS })
      return () => window.cancelIdleCallback(id)
    }
    const timer = setTimeout(prefetchAgentDrawer, IDLE_FALLBACK_MS)
    return () => clearTimeout(timer)
  }, [ready])
}

export interface LazyAgentDrawerProps extends AIAssistantDrawerProps {
  /**
   * A run of the viewer's own is going on this project (the page's poll of the running chats). The
   * drawer then mounts while closed: its socket stays open for the run, which carries the graph
   * refresh on the agent's writes and Agent in the Loop's status, as when it was always mounted.
   */
  ownRunActive: boolean
}

/**
 * The agent drawer as the graph page mounts it: nothing until it is first opened or a run of the
 * viewer's is going, then the drawer, kept mounted so its chat, session and socket survive a close.
 */
export function LazyAgentDrawer({ ownRunActive, ...props }: LazyAgentDrawerProps) {
  const [mounted, setMounted] = useState(false)
  if (!mounted && (props.isOpen || ownRunActive)) setMounted(true)
  return mounted ? <AgentDrawerChunk {...props} /> : null
}
