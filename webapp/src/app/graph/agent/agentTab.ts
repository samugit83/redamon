/**
 * The agent's full-screen tab (/graph/agent): one chat beside its Workspace, split by a handle the
 * person drags. The split and whether the Workspace shows are the person's, kept in this browser
 * and shared by every tab.
 */
import { useEffect, useRef } from 'react'

export const SPLIT_STORAGE_KEY = 'redamon-agent-tab-split'
export const WORKSPACE_STORAGE_KEY = 'redamon-agent-tab-workspace'

/** The Workspace's share of the width, before the person moves the handle. */
export const DEFAULT_SPLIT = 0.38
export const WORKSPACE_MIN_PX = 300
export const AGENT_MIN_PX = 460
export const SPLITTER_PX = 7
/** One arrow-key press on the focused handle. */
export const SPLIT_STEP = 0.02

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max)
}

/**
 * The Workspace's width in pixels for `ratio` of a `total`-pixel window: never under its minimum,
 * never leaving the chat under its own. A window too narrow for both keeps the ratio as it is.
 */
export function workspaceWidth(ratio: number, total: number): number {
  const room = Math.max(0, total - SPLITTER_PX)
  const max = room - AGENT_MIN_PX
  if (max < WORKSPACE_MIN_PX) return Math.round(room * clamp(ratio, 0, 1))
  return Math.round(clamp(room * ratio, WORKSPACE_MIN_PX, max))
}

/** The ratio a Workspace `width` pixels wide is of a `total`-pixel window. */
export function splitRatio(width: number, total: number): number {
  const room = total - SPLITTER_PX
  return room > 0 ? clamp(width / room, 0, 1) : DEFAULT_SPLIT
}

export function readSplit(): number {
  try {
    const n = Number.parseFloat(window.localStorage.getItem(SPLIT_STORAGE_KEY) ?? '')
    return Number.isFinite(n) && n > 0 && n < 1 ? n : DEFAULT_SPLIT
  } catch {
    return DEFAULT_SPLIT
  }
}

export function writeSplit(ratio: number): void {
  try {
    window.localStorage.setItem(SPLIT_STORAGE_KEY, ratio.toFixed(4))
  } catch {
    // Private mode or a full quota: the split still applies to this tab.
  }
}

export function readWorkspaceShown(): boolean {
  try {
    return window.localStorage.getItem(WORKSPACE_STORAGE_KEY) !== '0'
  } catch {
    return true
  }
}

export function writeWorkspaceShown(shown: boolean): void {
  try {
    window.localStorage.setItem(WORKSPACE_STORAGE_KEY, shown ? '1' : '0')
  } catch {
    // As above.
  }
}

/**
 * The agent's writes to the graph, told from a full-screen tab to the graph pages of the same
 * browser. The agent keeps one socket per session, so while a tab holds a session the graph page's
 * drawer no longer gets its events, and the graph would not follow the agent's writes.
 */
const GRAPH_WRITES_CHANNEL = 'redamon-agent-graph-writes'

interface GraphWriteMessage {
  type: 'agent-graph-write'
  projectId: string
}

function openChannel(): BroadcastChannel | null {
  return typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(GRAPH_WRITES_CHANNEL)
}

export function announceAgentGraphWrite(projectId: string): void {
  const channel = openChannel()
  if (!channel) return
  channel.postMessage({ type: 'agent-graph-write', projectId } satisfies GraphWriteMessage)
  channel.close()
}

/** Calls `onWrite` when a full-screen tab says the agent wrote `projectId`'s graph. */
export function useAgentGraphWrites(projectId: string | null, onWrite: () => void): void {
  const onWriteRef = useRef(onWrite)
  useEffect(() => { onWriteRef.current = onWrite }, [onWrite])
  useEffect(() => {
    if (!projectId) return
    const channel = openChannel()
    if (!channel) return
    channel.onmessage = (e: MessageEvent<GraphWriteMessage>) => {
      if (e.data?.type === 'agent-graph-write' && e.data.projectId === projectId) onWriteRef.current()
    }
    return () => channel.close()
  }, [projectId])
}
