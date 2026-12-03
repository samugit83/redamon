/**
 * A scan's log stream ends with the scan's final status: it updates the project's shared scan
 * status (useScanStatus) at once, with no read, and a read already in flight cannot undo it.
 *
 * Run: npx vitest run src/hooks/useScanStatus.sse.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, renderHook } from '@testing-library/react'
import type { QueryClient } from '@tanstack/react-query'

import { useReconStatus } from './useReconStatus'
import { useTrufflehogRuns } from './useTrufflehogRuns'
import { useMultiPartialReconStatus } from './useMultiPartialReconStatus'
import { useReconSSE } from './useReconSSE'
import { useTrufflehogSSE } from './useTrufflehogSSE'
import { useMultiPartialReconSSE } from './useMultiPartialReconSSE'
import { idleState, isStatusRead, scanStatusAnswer, testQueryClient, withClient } from './__testing__/scanStatus'
import type { ScanStatusAnswer } from '@/lib/scanStatus'

class MockEventSource {
  static instances: MockEventSource[] = []
  url: string
  onerror: (() => void) | null = null
  onopen: (() => void) | null = null
  onmessage: ((ev: MessageEvent) => void) | null = null
  listeners: Record<string, (ev: MessageEvent) => void> = {}
  constructor(url: string) {
    this.url = url
    MockEventSource.instances.push(this)
  }
  addEventListener(type: string, cb: (ev: MessageEvent) => void) { this.listeners[type] = cb }
  emit(type: string, data: unknown) { this.listeners[type]?.({ data: JSON.stringify(data) } as MessageEvent) }
  close() {}
}
const streamAt = (url: string) => MockEventSource.instances.find(s => s.url === url)!

let client: QueryClient
let answer: ScanStatusAnswer
let fetchMock: ReturnType<typeof vi.fn>
const reads = () => fetchMock.mock.calls.filter(([url]) => isStatusRead(url)).length
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })

/** Lets the reads React Query started answer, and hands their results over. */
async function settle() {
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}

beforeEach(() => {
  vi.useFakeTimers()
  client = testQueryClient()
  answer = scanStatusAnswer()
  fetchMock = vi.fn(async (url: string) => (String(url).endsWith('/profiles') ? json({ profiles: [] }) : json(answer)))
  vi.stubGlobal('fetch', fetchMock)
  MockEventSource.instances = []
  vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource)
})
afterEach(() => {
  cleanup()
  client.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('a log stream\'s end event', () => {
  test('ends the recon in the shared status with no read', async () => {
    answer = scanStatusAnswer({ recon: idleState('running') })
    const { result } = renderHook(() => {
      const status = useReconStatus({ projectId: 'p1' })
      useReconSSE({ projectId: 'p1', enabled: true })
      return status
    }, { wrapper: withClient(client) })
    await settle()
    expect(result.current.state?.status).toBe('running')
    const before = reads()

    act(() => streamAt('/api/recon/p1/logs').emit('complete', { status: 'completed', completedAt: '2026-11-20T12:00:00Z', error: null }))
    expect(result.current.state).toMatchObject({ status: 'completed', completed_at: '2026-11-20T12:00:00Z' })
    expect(reads()).toBe(before)
  })

  test('a read in flight when the end arrives does not bring the old status back', async () => {
    answer = scanStatusAnswer({ recon: idleState('running') })
    const { result } = renderHook(() => {
      const status = useReconStatus({ projectId: 'p1' })
      useReconSSE({ projectId: 'p1', enabled: true })
      return status
    }, { wrapper: withClient(client) })
    await settle()

    let release!: () => void
    fetchMock.mockImplementationOnce(async () => {
      await new Promise<void>(resolve => { release = resolve })
      return json(scanStatusAnswer({ recon: idleState('running') }))
    })
    void client.refetchQueries()
    await settle()
    act(() => streamAt('/api/recon/p1/logs').emit('complete', { status: 'error', error: 'container exited' }))
    release()
    await settle()
    expect(result.current.state).toMatchObject({ status: 'error', error: 'container exited' })
  })

  test('ends only its own TruffleHog source and partial recon run', async () => {
    answer = scanStatusAnswer({
      trufflehog: { runs: [{ run_id: 'github', source: 'github', status: 'running' }, { run_id: 's3', source: 's3', status: 'running' }] },
      partialRecon: { runs: [{ run_id: 'r1', tool_id: 'Naabu', status: 'running' }, { run_id: 'r2', tool_id: 'Httpx', status: 'running' }] },
    })
    const { result } = renderHook(() => {
      const truffle = useTrufflehogRuns({ projectId: 'p1' })
      const partial = useMultiPartialReconStatus({ projectId: 'p1' })
      useTrufflehogSSE({ projectId: 'p1', source: 'github', enabled: true })
      useMultiPartialReconSSE({ projectId: 'p1', activeRunId: 'r2' })
      return { truffle, partial }
    }, { wrapper: withClient(client) })
    await settle()
    const before = reads()

    act(() => streamAt('/api/trufflehog/p1/github/logs').emit('complete', { status: 'completed', error: null }))
    act(() => streamAt('/api/recon/p1/partial/r2/logs').emit('complete', { status: 'error', error: 'tool crashed' }))

    expect(result.current.truffle.runs.map(r => `${r.source}:${r.status}`)).toEqual(['github:completed', 's3:running'])
    expect(result.current.partial.runs.map(r => `${r.run_id}:${r.status}`)).toEqual(['r1:running', 'r2:error'])
    expect(reads()).toBe(before)
  })
})
