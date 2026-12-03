import { useEffect, useEffectEvent } from 'react'

/**
 * A browser-wide notice that a project's tradecraft choices or skill switches were saved, so the
 * chat's counter badge reads its numbers again (§3.4 "The badge updates as soon as a switch
 * changes"). The project form and the drawer's Agent Skills & Tradecraft window post it after a
 * save; the badge listens. A change to the account's own library (a resource added, edited,
 * deleted or refreshed, the search settings, the librarian model) reaches every project: it is
 * posted with `projectId: null`.
 *
 * A BroadcastChannel delivers a post to every OTHER channel object of the same name, this tab's
 * included (never to the one that posted), so each listener hears a post once. Where there is no
 * BroadcastChannel, a listener set in this module stands in, for this tab only.
 */
export const TRADECRAFT_COUNTS_CHANNEL = 'redamon:tradecraft-counts'

export interface TradecraftCountsChange {
  /** Null: every project of the account. */
  projectId: string | null
}

type Listener = (change: TradecraftCountsChange) => void
const local = new Set<Listener>()
const hasChannel = () => typeof BroadcastChannel !== 'undefined'

export function postTradecraftCountsChanged(change: TradecraftCountsChange): void {
  if (!hasChannel()) {
    for (const l of [...local]) l(change)
    return
  }
  try {
    const ch = new BroadcastChannel(TRADECRAFT_COUNTS_CHANNEL)
    ch.postMessage(change)
    ch.close()
  } catch {
    for (const l of [...local]) l(change)
  }
}

function isChange(v: unknown): v is TradecraftCountsChange {
  if (!v || typeof v !== 'object') return false
  const { projectId } = v as { projectId?: unknown }
  return typeof projectId === 'string' || projectId === null
}

/** Calls `onChange` for every notice about `projectId` or every project (any notice when it is null). */
export function useTradecraftCountsChanged(projectId: string | null, onChange: Listener): void {
  const notify = useEffectEvent(onChange)
  useEffect(() => {
    const listener: Listener = (c) => { if (!projectId || c.projectId === null || c.projectId === projectId) notify(c) }
    let ch: BroadcastChannel | null = null
    if (hasChannel()) {
      try {
        ch = new BroadcastChannel(TRADECRAFT_COUNTS_CHANNEL)
        ch.onmessage = (e: MessageEvent) => { if (isChange(e.data)) listener(e.data) }
      } catch {
        ch = null
      }
    }
    if (!ch) local.add(listener)
    return () => {
      local.delete(listener)
      ch?.close()
    }
  }, [projectId])
}
