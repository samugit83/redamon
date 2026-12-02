'use client'

import { useState } from 'react'
import dynamic from 'next/dynamic'
import { retryImport } from './lazyChunk'
import type { AIAssistantDrawerProps } from './types'

// The drawer, its markdown, highlighter and styles are a chunk of their own (P1-6): /graph loads it
// when the drawer is first needed, not with the page.
const AgentDrawerChunk = dynamic(
  () => retryImport(() => import('./AgentDrawer')).then((m) => m.AgentDrawer),
  { ssr: false },
)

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
