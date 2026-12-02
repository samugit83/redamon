/**
 * P4-2 / GRAPH-7: the polls only the toolbar and the tabs show are read in those leaves. A poll
 * answer that did not change re-renders nothing; one that changed re-renders its leaf, never the
 * component that renders it (GraphPage, here a render-counting parent with stable props). The page
 * itself no longer calls any of these reads: checked at source level, as graphFirstWiring.test.ts.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LiveGraphToolbar/liveLeaves.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup } from '@testing-library/react'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render } from '@/hooks/__testing__/queryRender'
import { TUNNEL_POLL_MS } from '../../hooks/useTunnelStatus'

const toolbarRenders = vi.hoisted(() => ({ count: 0, last: null as null | Record<string, unknown> }))
vi.mock('../GraphToolbar', () => ({
  GraphToolbar: (props: Record<string, unknown>) => {
    toolbarRenders.count++
    toolbarRenders.last = props
    return null
  },
}))
vi.mock('../GraphToolbar/useOwnSandboxRunning', () => ({
  useOwnSandboxRunning: () => ({ running: false, refresh: () => {} }),
}))
const unseen = vi.hoisted(() => ({ counts: {} as Record<string, number>, total: 0, set: null as null | ((c: Record<string, number>) => void) }))
vi.mock('../../hooks/useUnseenCounts', async () => {
  const { useState, useCallback } = await import('react')
  return {
    useUnseenCounts: () => {
      const [counts, setCounts] = useState<Record<string, number>>({})
      unseen.set = setCounts
      return { counts, total: Object.values(counts).reduce((a, b) => a + b, 0), markSeen: useCallback(() => {}, []) }
    },
  }
})
const NO_SESSIONS = { totalCount: 0, jobs: [], refetch: async () => {} }
vi.mock('@/hooks/useActiveSessions', () => ({ useActiveSessions: () => NO_SESSIONS }))
const tabsRenders = vi.hoisted(() => ({ count: 0, last: null as null | Record<string, unknown> }))
vi.mock('../ViewTabs', () => ({
  ViewTabs: (props: Record<string, unknown>) => {
    tabsRenders.count++
    tabsRenders.last = props
    return null
  },
}))

import { LiveGraphToolbar } from './LiveGraphToolbar'
import { LiveViewTabs } from '../LiveViewTabs/LiveViewTabs'
import { AllNodesView } from '../../allNodesView'

const allNodes = new AllNodesView()
const NO_ROWS: never[] = []

let answer: unknown
const UP = { ngrok: { active: true, status: 'on', host: 'h.example', port: 1 }, chisel: { active: false, status: 'off' } }
const DOWN = { ngrok: { active: false, status: 'off' }, chisel: { active: false, status: 'off' } }

beforeEach(() => {
  vi.useFakeTimers()
  toolbarRenders.count = 0
  tabsRenders.count = 0
  answer = UP
  vi.stubGlobal('fetch', vi.fn(async () =>
    new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } })))
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
/** One poll period, then the answer's body read and React Query's batched notify (its own timer). */
const poll = async (ms: number) => {
  await wait(ms)
  for (let i = 0; i < 3; i++) await wait(1)
}

const onPause = async () => {}
const noop = () => {}
const onView = () => {}

describe('a poll answer re-renders its leaf, never the page', () => {
  test('the tunnel poll: unchanged answers render nothing, a changed one only the toolbar', async () => {
    let pageRenders = 0
    function Page() {
      pageRenders++
      return (
        <LiveGraphToolbar
          projectId="p1" userId="u1" afterGraphReady is3D={false} showLabels onToggle3D={noop} onToggleLabels={noop}
          onStartRecon={noop} hasReconData={false} onEmergencyPauseAll={onPause}
        />
      )
    }
    render(<Page />)
    await poll(0)
    expect(toolbarRenders.last?.tunnelStatus).toEqual(UP)
    const pageAfterMount = pageRenders
    const toolbarAfterFirst = toolbarRenders.count

    await poll(TUNNEL_POLL_MS)
    await poll(TUNNEL_POLL_MS)
    expect(vi.mocked(fetch).mock.calls.length).toBeGreaterThanOrEqual(3)
    expect(toolbarRenders.count).toBe(toolbarAfterFirst)

    answer = DOWN
    await poll(TUNNEL_POLL_MS)
    expect(toolbarRenders.last?.tunnelStatus).toEqual(DOWN)
    expect(toolbarRenders.count).toBe(toolbarAfterFirst + 1)
    expect(pageRenders).toBe(pageAfterMount)
  })

  test('the unseen badges: a changed count re-renders the tabs, not the page', async () => {
    let pageRenders = 0
    function Page() {
      pageRenders++
      return <LiveViewTabs projectId="p1" afterGraphReady activeView="graph" onViewChange={onView} allNodesView={allNodes} allNodesRows={NO_ROWS} />
    }
    render(<Page />)
    const pageBefore = pageRenders
    const tabsBefore = tabsRenders.count
    act(() => unseen.set?.({ killChain: 3 }))
    expect(tabsRenders.last?.unseenCounts).toEqual({ killChain: 3 })
    expect(tabsRenders.last?.unseenTotal).toBe(3)
    expect(tabsRenders.count).toBe(tabsBefore + 1)
    expect(pageRenders).toBe(pageBefore)
  })
})

describe('GraphPage reads none of these polls itself', () => {
  const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')
  test.each(['useTunnelStatus(', 'useActiveSessions(', 'useOwnSandboxRunning(', 'useUnseenCounts(',
    'useReconSSE(', 'useGvmSSE(', 'useGithubHuntSSE(', 'useTrufflehogSSE(', 'useSupplyChainSSE(', 'useMultiPartialReconSSE('])(
    '%s', (read) => {
      expect(pageSrc).not.toContain(read)
    })
})
