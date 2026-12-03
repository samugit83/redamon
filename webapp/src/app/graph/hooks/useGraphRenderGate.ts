'use client'

import { useEffect, useSyncExternalStore } from 'react'
import { isGraphRenderOff, shouldFetchGraph } from '../utils/renderGate'

/**
 * The Render switch's last known value, per project, in this browser.
 *
 * The saved switch lives in the user's preferences, whose read is one of the
 * slowest at mount; waiting for it delayed every /graph visit's graph read. The
 * hint lets the read start at once when the switch was on last time. It is only
 * a hint: when it says off, or there is none, the page waits for the
 * preferences as before, and once they answer they decide.
 */
const HINT_PREFIX = 'redamon.graphRenderHint.'

export function readRenderHint(projectId: string | null): boolean | null {
  if (!projectId) return null
  try {
    const v = window.localStorage.getItem(HINT_PREFIX + projectId)
    return v === 'on' ? true : v === 'off' ? false : null
  } catch {
    return null
  }
}

export function writeRenderHint(projectId: string, on: boolean): void {
  try {
    window.localStorage.setItem(HINT_PREFIX + projectId, on ? 'on' : 'off')
  } catch {
    // Storage blocked or full: the next visit waits for the preferences.
  }
}

// The hint only changes through this hook's own write, which follows a
// preferences change that already re-renders the page.
const subscribeNothing = () => () => {}

export interface GraphRenderGateInput {
  projectId: string | null
  prefsLoading: boolean
  renderEnabled: boolean
  activeView: string
}

export function useGraphRenderGate({ projectId, prefsLoading, renderEnabled, activeView }: GraphRenderGateInput) {
  const hint = useSyncExternalStore(subscribeNothing, () => readRenderHint(projectId), () => null)

  useEffect(() => {
    if (projectId && !prefsLoading) writeRenderHint(projectId, renderEnabled)
  }, [projectId, prefsLoading, renderEnabled])

  const gate = {
    prefsLoading: prefsLoading && hint !== true,
    renderEnabled: prefsLoading ? true : renderEnabled,
    activeView,
  }
  return { renderOff: isGraphRenderOff(gate), fetchEnabled: shouldFetchGraph(gate) }
}
