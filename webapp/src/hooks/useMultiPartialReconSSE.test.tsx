/**
 * A partial recon's log stream that drops is announced while it is retried,
 * and once it cannot be reopened the error says why (the endpoint is asked
 * once with fetch, since EventSource hides the HTTP status).
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { useMultiPartialReconSSE } from './useMultiPartialReconSSE'
import { STREAM_EVENT_ERROR } from './useReconSSE'
import { testQueryClient, withClient } from './__testing__/scanStatus'
import { installManualFrames } from '@/lib/__testing__/animationFrames'
import { DEFAULT_EARLIER_CAP, DEFAULT_STREAM_CAP, StreamRing } from '@/lib/streamBuffer'

class MockEventSource {
  static instances: MockEventSource[] = []
  url: string
  onerror: (() => void) | null = null
  onopen: (() => void) | null = null
  constructor(url: string) {
    this.url = url
    MockEventSource.instances.push(this)
  }
  listeners: Record<string, (ev: MessageEvent) => void> = {}
  addEventListener(type: string, cb: (ev: MessageEvent) => void) { this.listeners[type] = cb }
  close() {}
}

const stream = () => MockEventSource.instances[MockEventSource.instances.length - 1]

beforeEach(() => {
  MockEventSource.instances = []
  vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource)
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('useMultiPartialReconSSE', () => {
  test('retries are announced and cleared on reopen', () => {
    const { result } = renderHook(() => useMultiPartialReconSSE({ projectId: 'p1', activeRunId: 'r1' }), { wrapper: withClient(testQueryClient()) })
    act(() => { stream().onerror?.() })
    expect(result.current.error).toBe('Log stream disconnected; reconnecting (attempt 1 of 5)')
    act(() => { stream().onopen?.() })
    expect(result.current.error).toBeNull()
  })

  test('a stream that cannot be reopened carries the probed code and status', async () => {
    vi.useFakeTimers()
    const fetchMock = vi.fn(async () => new Response(
      JSON.stringify({ error: 'Failed to connect to partial recon log stream', code: 'orchestrator_timeout' }),
      { status: 504 },
    ))
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => useMultiPartialReconSSE({ projectId: 'p1', activeRunId: 'r1' }), { wrapper: withClient(testQueryClient()) })
    act(() => { stream().onerror?.() })
    for (let i = 0; i < 5; i++) {
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
      act(() => { stream().onerror?.() })
    }
    await act(async () => { await vi.runOnlyPendingTimersAsync() })
    expect(fetchMock).toHaveBeenCalledWith('/api/recon/p1/partial/r1/logs', expect.anything())
    expect(result.current.error).toBe('Failed to connect to partial recon log stream (orchestrator_timeout · HTTP 504)')
  })

  test("the stream's own error event shows a fixed line, not the exception text", () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const { result } = renderHook(() => useMultiPartialReconSSE({ projectId: 'p1', activeRunId: 'r1' }), { wrapper: withClient(testQueryClient()) })
    act(() => stream().listeners.error?.({ data: JSON.stringify({ error: 'No such container: partial-r1' }) } as MessageEvent))
    expect(result.current.error).toBe(STREAM_EVENT_ERROR)
    expect(consoleError).toHaveBeenCalledWith('Partial recon log stream error event:', 'No such container: partial-r1')
    consoleError.mockRestore()
  })
})

describe('useMultiPartialReconSSE log buffering (PROJ-12)', () => {
  const frames = installManualFrames()

  const line = (i: number) => ({ data: JSON.stringify({ log: `line ${i}`, timestamp: `t${i}`, level: 'info' }) } as MessageEvent)

  function renderCounted() {
    let renders = 0
    const hook = renderHook(() => { renders++; return useMultiPartialReconSSE({ projectId: 'p1', activeRunId: 'r1' }) },
      { wrapper: withClient(testQueryClient()) })
    return { ...hook, renders: () => renders }
  }

  test('many lines in one frame are one render and one copy of the log, not one per line', () => {
    const copies = vi.spyOn(StreamRing.prototype, 'items')
    const { result, renders } = renderCounted()
    const before = renders()
    act(() => { for (let i = 0; i < 500; i++) stream().listeners.log(line(i)) })
    expect(renders()).toBe(before)
    expect(result.current.logsMap.r1).toBeUndefined()

    frames.run()
    expect(renders()).toBe(before + 1)
    expect(copies).toHaveBeenCalledTimes(1)
    expect(result.current.logsMap.r1).toHaveLength(500)
    expect(result.current.logsMap.r1.at(-1)?.log).toBe('line 499')
    copies.mockRestore()
  })

  test('the cap keeps the newest lines', () => {
    const { result } = renderCounted()
    act(() => { for (let i = 0; i < DEFAULT_STREAM_CAP + 25; i++) stream().listeners.log(line(i)) })
    frames.run()
    const logs = result.current.logsMap.r1
    expect(logs).toHaveLength(DEFAULT_STREAM_CAP)
    expect(logs[0].log).toBe('line 25')
    expect(logs.at(-1)?.log).toBe(`line ${DEFAULT_STREAM_CAP + 24}`)
  })

  test("the lines past the cap stay readable for the run's drawer and download, and the gone ones are counted", () => {
    const { result } = renderCounted()
    const sent = DEFAULT_STREAM_CAP + DEFAULT_EARLIER_CAP + 30
    act(() => { for (let i = 0; i < sent; i++) stream().listeners.log(line(i)) })
    frames.run()
    const earlier = result.current.earlierMap.r1
    expect(earlier.count).toBe(DEFAULT_EARLIER_CAP)
    expect(earlier.dropped).toBe(30)
    const all = [...earlier.load(earlier.count), ...result.current.logsMap.r1]
    expect(all).toHaveLength(sent - 30)
    expect(all[0].log).toBe('line 30')
    expect(all.at(-1)?.log).toBe(`line ${sent - 1}`)

    act(() => { result.current.clearLogsForRun('r1') })
    expect(result.current.earlierMap.r1).toBeUndefined()
  })

  test('a cleared run releases its lines, and later lines start a new log', () => {
    const { result } = renderCounted()
    act(() => { stream().listeners.log(line(1)) })
    frames.run()
    act(() => { result.current.clearLogsForRun('r1') })
    expect(result.current.logsMap.r1).toBeUndefined()
    act(() => { stream().listeners.log(line(2)) })
    frames.run()
    expect(result.current.logsMap.r1.map(l => l.log)).toEqual(['line 2'])
  })
})
