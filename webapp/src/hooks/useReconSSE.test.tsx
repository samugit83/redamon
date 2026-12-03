/**
 * Strategy row 8: Domain batch group progress over the recon SSE stream.
 *
 * A batch runs the six pipeline phases once PER GROUP, so the phase counter
 * restarts at 1 every time a new domain begins. Without the outer group counter
 * the drawer cannot tell "group 2 starting" from "group 1 looping", and the
 * progress display reads as though the scan went backwards.
 *
 * The hook must also RESET the group state when the project changes, or a batch
 * project's "Group 3/3" would linger over an unrelated project's scan.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act, cleanup } from '@testing-library/react'
import { STREAM_EVENT_ERROR, describeStreamFailure, isStreamReconnecting, useReconSSE } from './useReconSSE'
import { testQueryClient, withClient } from './__testing__/scanStatus'
import { useStreamBufferView } from '@/lib/streamBuffer'

const wrapper = () => withClient(testQueryClient())

afterEach(cleanup)

class MockEventSource {
  static instances: MockEventSource[] = []
  url: string
  onerror: (() => void) | null = null
  onopen: (() => void) | null = null
  onmessage: ((ev: MessageEvent) => void) | null = null
  listeners: Record<string, (ev: MessageEvent) => void> = {}
  closed = false
  constructor(url: string) {
    this.url = url
    MockEventSource.instances.push(this)
  }
  addEventListener(type: string, cb: (ev: MessageEvent) => void) {
    this.listeners[type] = cb
  }
  emit(type: string, data: unknown) {
    this.listeners[type]?.({ data: JSON.stringify(data) } as MessageEvent)
  }
  close() { this.closed = true }
}

const logEvent = (over: Record<string, unknown> = {}) => ({
  log: 'line', timestamp: new Date().toISOString(), level: 'info',
  phase: null, phaseNumber: null, isPhaseStart: false,
  groupNumber: null, totalGroups: null, currentGroup: null, isGroupStart: false,
  ...over,
})

const groupMarker = (n: number, total: number, domain: string) => logEvent({
  log: `[Batch] Group ${n}/${total}: ${domain}`,
  isGroupStart: true, groupNumber: n, totalGroups: total, currentGroup: domain,
})

/** The hook, and its lines as the drawer renders them (useStreamBufferView). */
function mount(projectId = 'p1') {
  return renderHook(
    ({ id }: { id: string }) => {
      const sse = useReconSSE({ projectId: id, enabled: true })
      const view = useStreamBufferView(sse.logBuffer)
      return { ...sse, logs: view.items, earlierCount: view.earlierCount, loadEarlier: view.loadEarlier }
    },
    { initialProps: { id: projectId }, wrapper: wrapper() },
  )
}

const stream = () => MockEventSource.instances[MockEventSource.instances.length - 1]

// The lines reach the drawer once per animation frame; a test runs the frame when it says so.
let frames: FrameRequestCallback[] = []
function runFrame() {
  const pending = frames
  frames = []
  act(() => { for (const cb of pending) cb(performance.now()) })
}

beforeEach(() => {
  MockEventSource.instances = []
  frames = []
  vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource)
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => frames.push(cb))
  vi.stubGlobal('cancelAnimationFrame', () => {})
})

describe('group progress', () => {
  test('a group marker sets the outer progress', () => {
    const { result } = mount()
    act(() => stream().emit('log', groupMarker(2, 3, 'domain3.com')))

    expect(result.current.groupNumber).toBe(2)
    expect(result.current.totalGroups).toBe(3)
    expect(result.current.currentGroup).toBe('domain3.com')
  })

  test('a later group replaces the earlier one', () => {
    const { result } = mount()
    act(() => stream().emit('log', groupMarker(1, 3, 'a.com')))
    act(() => stream().emit('log', groupMarker(3, 3, 'c.com')))

    expect(result.current.groupNumber).toBe(3)
    expect(result.current.currentGroup).toBe('c.com')
  })

  test('a phase restart inside a group does not clear the group', () => {
    // The exact confusion this exists to prevent: phase 1 arriving again.
    const { result } = mount()
    act(() => stream().emit('log', groupMarker(2, 3, 'b.com')))
    act(() => stream().emit('log', logEvent({
      isPhaseStart: true, phase: 'Domain Discovery', phaseNumber: 1,
    })))

    expect(result.current.currentPhaseNumber).toBe(1)
    expect(result.current.groupNumber).toBe(2)
    expect(result.current.currentGroup).toBe('b.com')
  })

  test('an ordinary log line leaves the group progress untouched', () => {
    const { result } = mount()
    act(() => stream().emit('log', groupMarker(1, 2, 'a.com')))
    act(() => stream().emit('log', logEvent({ log: '[*][httpx] probing' })))

    expect(result.current.groupNumber).toBe(1)
  })

  test('a single-domain scan reports no group progress', () => {
    const { result } = mount()
    act(() => stream().emit('log', logEvent({
      isPhaseStart: true, phase: 'Port Scanning', phaseNumber: 2,
    })))

    expect(result.current.groupNumber).toBeNull()
    expect(result.current.totalGroups).toBeNull()
    expect(result.current.currentGroup).toBeNull()
  })
})

describe('reset', () => {
  test('switching project clears the previous project group progress', () => {
    const { result, rerender } = mount('p1')
    act(() => stream().emit('log', groupMarker(3, 3, 'c.com')))
    expect(result.current.groupNumber).toBe(3)

    rerender({ id: 'p2' })

    expect(result.current.groupNumber).toBeNull()
    expect(result.current.currentGroup).toBeNull()
  })

  test('clearLogs clears the group progress too', () => {
    const { result } = mount()
    act(() => stream().emit('log', groupMarker(2, 2, 'b.com')))
    act(() => result.current.clearLogs())

    expect(result.current.groupNumber).toBeNull()
    expect(result.current.totalGroups).toBeNull()
    expect(result.current.currentGroup).toBeNull()
  })
})

describe('a stream that cannot be reopened says why', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  test('each retry is announced, and the final error carries the probed status', async () => {
    vi.useFakeTimers()
    const fetchMock = vi.fn(async () => new Response(
      JSON.stringify({ error: 'Failed to connect to recon log stream', code: 'orchestrator_unreachable' }),
      { status: 503 },
    ))
    vi.stubGlobal('fetch', fetchMock)
    const onError = vi.fn()
    const { result } = renderHook(() => useReconSSE({ projectId: 'p1', enabled: true, onError }), { wrapper: wrapper() })

    act(() => { stream().onerror?.() })
    expect(result.current.error).toBe('Log stream disconnected; reconnecting (attempt 1 of 5)')
    expect(isStreamReconnecting(result.current.error)).toBe(true)

    for (let i = 0; i < 5; i++) {
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
      act(() => { stream().onerror?.() })
    }
    await act(async () => { await vi.runOnlyPendingTimersAsync() })
    expect(fetchMock).toHaveBeenCalledWith('/api/recon/p1/logs', expect.anything())
    expect(result.current.error).toBe('Failed to connect to recon log stream (orchestrator_unreachable · HTTP 503)')
    expect(isStreamReconnecting(result.current.error)).toBe(false)
    expect(onError).toHaveBeenCalledWith('Failed to connect to recon log stream (orchestrator_unreachable · HTTP 503)')
  })

  test('a reopened stream clears the notice', () => {
    const { result } = renderHook(() => useReconSSE({ projectId: 'p1', enabled: true }), { wrapper: wrapper() })
    act(() => { stream().onerror?.() })
    expect(result.current.error).toMatch(/reconnecting/)
    act(() => { stream().onopen?.() })
    expect(result.current.error).toBeNull()
  })
})

describe('describeStreamFailure', () => {
  afterEach(() => vi.unstubAllGlobals())

  test('no answer at all is a network error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch') }))
    expect(await describeStreamFailure('/api/recon/p1/logs')).toBe('Connection lost. Max reconnection attempts reached. (network_error)')
  })

  test('a stream that answers again was interrupted mid-way', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('', { status: 200 })))
    expect(await describeStreamFailure('/api/recon/p1/logs')).toBe('Connection lost. Max reconnection attempts reached. (stream_interrupted)')
  })
})

describe("the stream's own error event", () => {
  test('shows a fixed line; the orchestrator exception text stays in the console', () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const onError = vi.fn()
    const { result } = renderHook(() => useReconSSE({ projectId: 'p1', enabled: true, onError }), { wrapper: wrapper() })
    act(() => stream().emit('error', { error: '404 Client Error: Not Found ("No such container: redamon-recon-p1 on 10.0.0.7")' }))
    expect(result.current.error).toBe(STREAM_EVENT_ERROR)
    expect(onError).toHaveBeenCalledWith(STREAM_EVENT_ERROR)
    expect(consoleError).toHaveBeenCalledWith('Recon log stream error event:', expect.stringContaining('No such container'))
    consoleError.mockRestore()
  })
})

/**
 * GRAPH-6, the browser half: the orchestrator replays the whole run log on
 * every connection, and the hook appended the replay to what it already had,
 * so every reconnect showed each line once more.
 */
describe('a reconnect leaves no duplicate lines', () => {
  afterEach(() => { vi.useRealTimers() })

  const lines = (r: { current: { logs: readonly { log: string }[] } }) => {
    runFrame()
    return r.current.logs.map(l => l.log)
  }

  test('the replay after a dropped stream replaces the lines it repeats', async () => {
    // The frames stay the test's own (runFrame); only the reconnect backoff is faked.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const { result } = mount()
    const first = stream()
    act(() => { first.emit('log', logEvent({ log: 'a' })); first.emit('log', logEvent({ log: 'b' })) })
    expect(lines(result)).toEqual(['a', 'b'])

    act(() => { first.onerror?.() })
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
    const second = stream()
    expect(second).not.toBe(first)
    // Until the replay starts, the drawer keeps what it had rather than going blank.
    expect(lines(result)).toEqual(['a', 'b'])

    act(() => {
      second.emit('log', logEvent({ log: 'a' }))
      second.emit('log', logEvent({ log: 'b' }))
      second.emit('log', logEvent({ log: 'c' }))
    })
    expect(lines(result)).toEqual(['a', 'b', 'c'])
  })

  test('a new onLog callback does not reopen the stream', () => {
    const { rerender } = renderHook(
      ({ onLog }: { onLog: () => void }) => useReconSSE({ projectId: 'p1', enabled: true, onLog }),
      { initialProps: { onLog: () => {} }, wrapper: wrapper() },
    )
    expect(MockEventSource.instances).toHaveLength(1)
    const onLog = vi.fn()
    rerender({ onLog })
    expect(MockEventSource.instances).toHaveLength(1)
    expect(stream().closed).toBe(false)

    act(() => stream().emit('log', logEvent({ log: 'x' })))
    expect(onLog).toHaveBeenCalledWith(expect.objectContaining({ log: 'x' }))
  })
})

/**
 * GRAPH-6: the lines go through a capped stream buffer. A line re-renders nothing by itself; the
 * drawer sees at most one new list per frame, the newest lines always in it, the oldest moved to
 * "earlier", and another project's lines released at the switch.
 */
describe('the lines are capped, batched per frame, and released on a switch', () => {
  test('a burst of lines renders once, in the next frame', () => {
    let renders = 0
    renderHook(() => {
      renders++
      const sse = useReconSSE({ projectId: 'p1', enabled: true })
      return useStreamBufferView(sse.logBuffer).items
    }, { wrapper: wrapper() })
    // The replay's first line, so the frame below holds an ordinary burst.
    act(() => { stream().emit('log', logEvent({ log: 'first' })) })
    runFrame()
    const before = renders
    act(() => { for (let i = 0; i < 200; i++) stream().emit('log', logEvent({ log: `l${i}` })) })
    expect(renders).toBe(before)
    runFrame()
    expect(renders).toBe(before + 1)
  })

  test('the holder of the stream does not re-render per line', () => {
    let holderRenders = 0
    const { result } = renderHook(() => {
      holderRenders++
      return useReconSSE({ projectId: 'p1', enabled: true })
    }, { wrapper: wrapper() })
    const before = holderRenders
    act(() => { for (let i = 0; i < 50; i++) stream().emit('log', logEvent({ log: `l${i}` })) })
    runFrame()
    expect(holderRenders).toBe(before)
    expect(result.current.logBuffer).toBeDefined()
  })

  test('past the cap the newest lines stay shown and the oldest move to earlier', () => {
    const { result } = mount()
    const total = 5_000 + 30
    act(() => { for (let i = 0; i < total; i++) stream().emit('log', logEvent({ log: `l${i}` })) })
    runFrame()
    expect(result.current.logs).toHaveLength(5_000)
    expect(result.current.logs[0].log).toBe('l30')
    expect(result.current.logs[4_999].log).toBe(`l${total - 1}`)
    expect(result.current.earlierCount).toBe(30)
    expect(result.current.loadEarlier(30).map(l => l.log)).toEqual(Array.from({ length: 30 }, (_, i) => `l${i}`))
  })

  test('another project starts with no lines, in the render that switches', () => {
    const { result, rerender } = mount('p1')
    act(() => { stream().emit('log', logEvent({ log: 'p1 line' })) })
    runFrame()
    expect(result.current.logs.map(l => l.log)).toEqual(['p1 line'])
    rerender({ id: 'p2' })
    expect(result.current.logs).toEqual([])
  })

  test('clearLogs empties the lines', () => {
    const { result } = mount()
    act(() => { stream().emit('log', logEvent({ log: 'x' })) })
    runFrame()
    act(() => result.current.clearLogs())
    runFrame()
    expect(result.current.logs).toEqual([])
  })
})
