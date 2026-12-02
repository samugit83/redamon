/**
 * The project's scan status is one read (P2-3, P3-1; GRAPH-7, GRAPH-10, PROJ-11): every component
 * that shows a scanner shares it, it polls 5 s while a scan works and 30 s otherwise, and never
 * while the tab is hidden. The log streams' end events: useScanStatus.sse.test.tsx.
 *
 * Run: npx vitest run src/hooks/useScanStatus.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, render, renderHook } from '@testing-library/react'
import type { QueryClient } from '@tanstack/react-query'

import { useScanStatus } from './useScanStatus'
import { useReconStatus } from './useReconStatus'
import { useGvmStatus } from './useGvmStatus'
import { useTrufflehogRuns } from './useTrufflehogRuns'
import { idleState, isStatusRead, scanStatusAnswer, testQueryClient, withClient } from './__testing__/scanStatus'
import { LIVE_ACTIVE_POLL_MS, LIVE_IDLE_POLL_MS } from '@/lib/queryKeys'
import type { ScanStatusAnswer } from '@/lib/scanStatus'

let client: QueryClient
let answer: ScanStatusAnswer
let fetchMock: ReturnType<typeof vi.fn>
const reads = (projectId = 'p1') => fetchMock.mock.calls.filter(([url]) => isStatusRead(url, projectId)).length
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })

/** Lets the reads React Query started answer, and hands their results over. */
async function settle(ms = 0) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') })
  window.dispatchEvent(new Event('visibilitychange'))
}

beforeEach(() => {
  vi.useFakeTimers()
  client = testQueryClient()
  answer = scanStatusAnswer()
  fetchMock = vi.fn(async (url: string) => {
    if (isStatusRead(url) || isStatusRead(url, 'p2')) return json(answer)
    throw new Error(`unexpected request ${url}`)
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  client.clear()
  setHidden(false)
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('one read for every component', () => {
  function Toolbar() {
    const recon = useReconStatus({ projectId: 'p1' })
    const gvm = useGvmStatus({ projectId: 'p1' })
    return <span data-testid="toolbar">{`${recon.state?.status}/${gvm.state?.status}`}</span>
  }
  function Settings() {
    const { data } = useScanStatus('p1')
    const truffle = useTrufflehogRuns({ projectId: 'p1', enabled: false })
    return <span data-testid="settings">{`${data?.recon.data?.status}/${truffle.runs.length}`}</span>
  }

  test('two components showing four scanners make one request, and one per poll', async () => {
    answer = scanStatusAnswer({ recon: idleState('running') })
    const { getByTestId } = render(<><Toolbar /><Settings /></>, { wrapper: withClient(client) })
    await settle()
    expect(reads()).toBe(1)
    expect(getByTestId('toolbar').textContent).toBe('running/idle')
    expect(getByTestId('settings').textContent).toBe('running/0')

    await settle(LIVE_ACTIVE_POLL_MS)
    expect(reads()).toBe(2)
    await settle(LIVE_ACTIVE_POLL_MS * 3)
    expect(reads()).toBe(5)
  })

  test('nothing is read for a project not chosen yet', async () => {
    renderHook(() => useReconStatus({ projectId: null }), { wrapper: withClient(client) })
    await settle(LIVE_IDLE_POLL_MS * 2)
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('the poll\'s pace', () => {
  test('5 s while a scan works, 30 s once nothing does', async () => {
    answer = scanStatusAnswer({ trufflehog: { runs: [{ run_id: 'github', source: 'github', status: 'running' }] } })
    renderHook(() => useScanStatus('p1'), { wrapper: withClient(client) })
    await settle()
    expect(reads()).toBe(1)
    await settle(LIVE_ACTIVE_POLL_MS)
    expect(reads()).toBe(2)

    answer = scanStatusAnswer()
    await settle(LIVE_ACTIVE_POLL_MS)
    expect(reads()).toBe(3)
    await settle(LIVE_IDLE_POLL_MS - 1)
    expect(reads()).toBe(3)
    await settle(1)
    expect(reads()).toBe(4)
  })

  test('a paused scan waits for a person: it is polled at the idle pace', async () => {
    answer = scanStatusAnswer({ recon: idleState('paused') })
    renderHook(() => useReconStatus({ projectId: 'p1' }), { wrapper: withClient(client) })
    await settle()
    await settle(LIVE_ACTIVE_POLL_MS * 2)
    expect(reads()).toBe(1)
    await settle(LIVE_IDLE_POLL_MS)
    expect(reads()).toBe(2)
  })
})

describe('a hidden tab', () => {
  test('is not polled, and is read once when shown again', async () => {
    answer = scanStatusAnswer({ recon: idleState('running') })
    renderHook(() => useReconStatus({ projectId: 'p1' }), { wrapper: withClient(client) })
    await settle()
    expect(reads()).toBe(1)

    setHidden(true)
    await settle(LIVE_IDLE_POLL_MS * 10)
    expect(reads()).toBe(1)

    setHidden(false)
    await settle()
    expect(reads()).toBe(2)
  })
})

describe('actions and the project switch', () => {
  test('a stop shows its answer at once, then every scanner is read again', async () => {
    answer = scanStatusAnswer({ gvm: idleState('running') })
    fetchMock.mockImplementation(async (url: string) => (String(url).endsWith('/gvm/p1/stop')
      ? json(idleState('stopping'))
      : json(answer)))
    const { result } = renderHook(() => useGvmStatus({ projectId: 'p1' }), { wrapper: withClient(client) })
    await settle()
    const before = reads()
    answer = scanStatusAnswer({ gvm: idleState('idle') })
    await act(async () => { await result.current.stopGvm() })
    await settle()
    expect(reads()).toBe(before + 1)
    expect(result.current.state?.status).toBe('idle')
  })

  test('another project starts from nothing: the last project\'s state is never shown for it', async () => {
    answer = scanStatusAnswer({ recon: idleState('running') })
    const { result, rerender } = renderHook(({ id }) => useReconStatus({ projectId: id }), {
      wrapper: withClient(client), initialProps: { id: 'p1' },
    })
    await settle()
    expect(result.current.state?.status).toBe('running')

    let release!: () => void
    fetchMock.mockImplementationOnce(async () => {
      await new Promise<void>(resolve => { release = resolve })
      return json(scanStatusAnswer({ recon: { ...idleState('idle'), project_id: 'p2' } }))
    })
    rerender({ id: 'p2' })
    expect(result.current.state).toBeNull()
    release()
    await settle()
    expect(result.current.state).toMatchObject({ project_id: 'p2', status: 'idle' })
    expect(reads('p2')).toBe(1)
  })
})
