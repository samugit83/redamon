/**
 * Launch-flow tests for useAiAttackSurface (fetch + EventSource mocked).
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook as renderInDom, act, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { LIVE_ACTIVE_POLL_MS } from '@/lib/queryKeys'
import { useStreamBufferView } from '@/lib/streamBuffer'
import { useAiAttackSurface } from './useAiAttackSurface'

afterEach(cleanup)

// The status poll is a query: each test gets its own client, retrying nothing.
let client: QueryClient
function renderHook<P, R>(hook: (props: P) => R, options: { initialProps?: P } = {}) {
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return renderInDom(hook, { ...options, wrapper })
}
/** The hook, plus the lines its log view (GauntletLog) renders from its stream buffer. */
function useGauntlet(projectId: string | null) {
  const s = useAiAttackSurface(projectId)
  const { items } = useStreamBufferView(s.logBuffer)
  return { ...s, logs: items }
}
/** The log view's next frame, when the lines pushed since the last one are rendered. */
const nextFrame = () => act(() => { vi.advanceTimersToNextFrame() })

/** Past the next status tick. */
const POLL = LIVE_ACTIVE_POLL_MS + 500

class MockEventSource {
  static instances: MockEventSource[] = []
  url: string
  onerror: (() => void) | null = null
  onopen: (() => void) | null = null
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
  close() {
    this.closed = true
  }
}

function routedFetch(routes: Record<string, unknown>) {
  return vi.fn(async (url: string) => {
    const key = Object.keys(routes).find((k) => url.includes(k))
    const payload = key ? routes[key] : {}
    return { ok: true, json: async () => payload } as Response
  })
}

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  MockEventSource.instances = []
  vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource)
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('useAiAttackSurface', () => {
  test('loadTargets populates targets', async () => {
    vi.stubGlobal('fetch', routedFetch({ '/targets': { targets: [{ baseUrl: 'http://h', path: '/c' }] } }))
    const { result } = renderHook(() => useAiAttackSurface('p1'))
    await act(async () => { await result.current.loadTargets() })
    expect(result.current.targets).toHaveLength(1)
  })

  test('launch posts to start, opens SSE, and records phase from log events', async () => {
    vi.stubGlobal('fetch', routedFetch({
      '/start': { run_id: 'r1', status: 'running', tool: 'garak' },
      '/status': { run_id: 'r1', status: 'running' },
    }))
    const { result } = renderHook(() => useGauntlet('p1'))

    await act(async () => {
      await result.current.launch({
        tool: 'garak', targets: [{ baseurl: 'http://h', path: '/c' }],
        bounds: { trials: 1 }, roe_confirmed: true, probes: ['dan'],
      })
    })

    expect(result.current.run?.run_id).toBe('r1')
    // SSE opened against the run's log stream
    const es = MockEventSource.instances[0]
    expect(es.url).toContain('/api/ai-attack-surface/p1/r1/logs')

    // A phase-start log event advances the tracked phase
    act(() => { es.emit('log', { log: '[Phase 2] Target loading', phase: 'Target loading', phaseNumber: 2, isPhaseStart: true, level: 'info' }) })
    expect(result.current.phase).toEqual({ name: 'Target loading', num: 2 })
    nextFrame()
    expect(result.current.logs).toHaveLength(1)
  })

  test('reconnects to an in-flight run on mount (stateful across refresh)', async () => {
    vi.stubGlobal('fetch', routedFetch({
      '/all': { runs: [{ run_id: 'r9', status: 'running', tool: 'pyrit' }] },
      '/status': { run_id: 'r9', status: 'running' },
    }))
    const { result } = renderHook(() => useGauntlet('p1'))
    // the mount effect fires reconnect() -> /all -> finds the running run
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })

    expect(result.current.run?.run_id).toBe('r9')          // status restored
    const es = MockEventSource.instances.find((e) => e.url.includes('/r9/logs'))
    expect(es).toBeTruthy()                                  // log stream re-attached
    // live logs resume after reconnect
    act(() => { es!.emit('log', { log: 'resumed', level: 'info' }) })
    nextFrame()
    expect(result.current.logs.map((l) => l.log)).toContain('resumed')
  })

  test('AAS-1: log lines re-render neither the hook\'s page nor anything but the log view', async () => {
    vi.stubGlobal('fetch', routedFetch({
      '/all': { runs: [{ run_id: 'r9', status: 'running', tool: 'garak' }] },
      '/status': { run_id: 'r9', status: 'running' },
    }))
    let pageRenders = 0
    const { result } = renderHook(() => { pageRenders++; return useAiAttackSurface('p1') })
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    const es = MockEventSource.instances.find((e) => e.url.includes('/r9/logs'))!
    let viewRenders = 0
    const view = renderInDom(() => { viewRenders++; return useStreamBufferView(result.current.logBuffer) })
    const before = { page: pageRenders, view: viewRenders }

    act(() => { for (let i = 0; i < 300; i++) es.emit('log', { log: `line ${i}`, level: 'info' }) })
    nextFrame()
    expect(pageRenders).toBe(before.page)
    expect(viewRenders).toBe(before.view + 1)
    expect(view.result.current.items).toHaveLength(300)
    expect(view.result.current.items.at(-1)?.log).toBe('line 299')
  })

  test('does NOT reconnect when there is no active run', async () => {
    vi.stubGlobal('fetch', routedFetch({ '/all': { runs: [{ run_id: 'old', status: 'completed' }] } }))
    const { result } = renderHook(() => useAiAttackSurface('p1'))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(result.current.run).toBeNull()
    expect(MockEventSource.instances).toHaveLength(0)
  })

  test('stream onopen resets logs so a full-history replay does not duplicate', async () => {
    vi.stubGlobal('fetch', routedFetch({
      '/all': { runs: [{ run_id: 'r9', status: 'running', tool: 'garak' }] },
      '/status': { run_id: 'r9', status: 'running' },
    }))
    const { result } = renderHook(() => useGauntlet('p1'))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    const es = MockEventSource.instances.find((e) => e.url.includes('/r9/logs'))!
    act(() => { es.emit('log', { log: 'stale', level: 'info' }) })   // pre-replay line
    nextFrame()
    expect(result.current.logs).toHaveLength(1)
    // server (re)opens the stream and replays from the start -> client resets
    act(() => { es.onopen?.() })
    nextFrame()
    expect(result.current.logs).toHaveLength(0)
    act(() => { es.emit('log', { log: 'fresh', level: 'info' }) })
    nextFrame()
    expect(result.current.logs.map((l) => l.log)).toEqual(['fresh'])
  })

  test('completion stops the stream and loads findings', async () => {
    vi.stubGlobal('fetch', routedFetch({
      '/start': { run_id: 'r1', status: 'running' },
      '/status': { run_id: 'r1', status: 'completed' },
      '/findings': { findings: [{ id: 'aiatk_1', source: 'garak' }] },
    }))
    const { result } = renderHook(() => useAiAttackSurface('p1'))
    await act(async () => {
      await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
    })
    // advance to trigger the status poll -> sees completed -> loads findings.
    // advanceTimersByTimeAsync flushes the async fetch chain, so assert directly
    // (waitFor would hang under fake timers).
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL) })
    expect(result.current.findings).toHaveLength(1)
    expect(MockEventSource.instances[0].closed).toBe(true)
  })

  describe('failures keep their cause', () => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

    function failingFetch(routes: Record<string, () => Response | Promise<Response>>) {
      return vi.fn(async (url: string) => {
        const key = Object.keys(routes).find((k) => url.includes(k))
        return key ? routes[key]() : json(200, {})
      })
    }

    test('a failed target load is an error with code and status, not "no endpoints"', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/targets': () => json(500, { error: 'Failed to load the LLM endpoints', code: 'Neo.TransientError.General.DatabaseUnavailable', targets: [] }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => { await result.current.loadTargets() })
      expect(result.current.targetsError)
        .toBe('Failed to load the LLM endpoints (Neo.TransientError.General.DatabaseUnavailable · HTTP 500)')
      expect(result.current.targets).toEqual([])
    })

    test('a failed findings load keeps the findings already shown and says why', async () => {
      let fail = false
      vi.stubGlobal('fetch', failingFetch({
        '/findings': () => fail
          ? json(500, { error: 'Failed to load AI Gauntlet findings', code: 'Neo4jError', findings: [] })
          : json(200, { findings: [{ id: 'aiatk_1', source: 'garak' }] }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => { await result.current.loadFindings() })
      fail = true
      await act(async () => { await result.current.loadFindings() })
      expect(result.current.findings).toHaveLength(1)
      expect(result.current.findingsError).toBe('Failed to load AI Gauntlet findings (Neo4jError · HTTP 500)')
    })

    test('a launch refusal keeps its code and upstream status for the start modal', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/start': () => json(500, { error: 'Failed to start AI Gauntlet scan', code: 'orchestrator_error', upstreamStatus: 500 }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      let state: unknown
      await act(async () => {
        state = await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      expect(state).toBeNull()
      expect(result.current.getLastStartError()).toEqual({
        message: 'Failed to start AI Gauntlet scan', status: 500, code: 'orchestrator_error', upstreamStatus: 500,
      })
      expect(result.current.error).toBe('Failed to start AI Gauntlet scan (orchestrator_error · HTTP 500 · upstream HTTP 500)')
    })

    test('a launch that got no answer is a network error, not "Failed to fetch"', async () => {
      vi.stubGlobal('fetch', failingFetch({ '/start': () => { throw new TypeError('Failed to fetch') } }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      expect(result.current.getLastStartError()).toEqual({ message: 'Failed to launch', status: 0, code: 'network_error' })
      expect(result.current.error).toBe('Failed to launch (network_error)')
    })

    test('a failed stop keeps the run live, says why, and resumes the stream', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/start': () => json(200, { run_id: 'r1', status: 'running', tool: 'garak' }),
        '/stop': () => json(503, { error: 'Failed to stop AI Gauntlet scan', code: 'orchestrator_unreachable', cause: 'ECONNREFUSED' }),
        '/findings': () => json(200, { findings: [] }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      await act(async () => { await result.current.stop() })
      expect(result.current.run?.status).toBe('running')
      expect(result.current.error).toBe('Failed to stop AI Gauntlet scan (orchestrator_unreachable · HTTP 503)')
      const streams = MockEventSource.instances.filter((e) => e.url.includes('/r1/logs'))
      expect(streams).toHaveLength(2)
      expect(streams[0].closed).toBe(true)
      expect(streams[1].closed).toBe(false)
    })

    test('an orchestrator refusal of the stop is prefixed so it reads as the stop failing', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/start': () => json(200, { run_id: 'r1', status: 'running', tool: 'garak' }),
        '/stop': () => json(502, { error: 'Service not initialized', code: 'orchestrator_error', upstreamStatus: 503 }),
        '/findings': () => json(200, { findings: [] }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      await act(async () => { await result.current.stop() })
      expect(result.current.error)
        .toBe('Stop failed: Service not initialized (orchestrator_error · HTTP 502 · upstream HTTP 503)')
    })

    test('an unreachable status poll keeps the run and says the status is unavailable', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/start': () => json(200, { run_id: 'r1', status: 'running', tool: 'garak' }),
        '/status': () => json(503, { error: 'AI Gauntlet status unavailable', code: 'orchestrator_unreachable' }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      await act(async () => { await vi.advanceTimersByTimeAsync(POLL) })
      expect(result.current.run?.status).toBe('running')
      expect(result.current.statusError).toBe('AI Gauntlet status unavailable (orchestrator_unreachable · HTTP 503)')
    })

    test('a run list the orchestrator could not give is "status unavailable", not "no run"', async () => {
      vi.stubGlobal('fetch', failingFetch({
        '/all': () => json(503, { error: 'AI Gauntlet runs unavailable', code: 'orchestrator_unreachable' }),
      }))
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => { await vi.advanceTimersByTimeAsync(0) })
      expect(result.current.run).toBeNull()
      expect(result.current.statusError).toBe('AI Gauntlet runs unavailable (orchestrator_unreachable · HTTP 503)')
    })

    test('a dropped log stream is reported, and the run is polled at once', async () => {
      const fetchMock = failingFetch({
        '/start': () => json(200, { run_id: 'r1', status: 'running', tool: 'garak' }),
        '/status': () => json(200, { run_id: 'r1', status: 'running' }),
      })
      vi.stubGlobal('fetch', fetchMock)
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      const polls = () => fetchMock.mock.calls.filter(([u]) => String(u).includes('/status')).length
      expect(polls()).toBe(0)
      await act(async () => { MockEventSource.instances[0].onerror?.() })
      expect(result.current.streamError).toBe('Log stream lost')
      expect(polls()).toBe(1)
    })

    test('an orchestrator stream error is reported without its raw text', async () => {
      vi.stubGlobal('fetch', failingFetch({ '/start': () => json(200, { run_id: 'r1', status: 'running' }) }))
      const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
      const { result } = renderHook(() => useAiAttackSurface('p1'))
      await act(async () => {
        await result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
      })
      act(() => { MockEventSource.instances[0].emit('error', { error: 'docker.errors.APIError: 500 Server Error' }) })
      spy.mockRestore()
      expect(result.current.streamError).toMatch(/^Log stream lost/)
      expect(result.current.streamError).not.toContain('docker')
    })
  })
})

/**
 * AAS-2: a project switch while a run is attached. Project A's stream and its status poll used to
 * keep running on B's page (reconnect() bailed out while A's stream was set), A's run stayed on
 * screen, and Stop sent A's run id to B's stop route.
 */
describe('a project switch', () => {
  const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

  test('detaches A\'s stream and poll, clears A\'s run, and attaches B\'s own run', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === '/api/ai-attack-surface/pA/all') return ok({ runs: [{ run_id: 'rA', status: 'running', tool: 'garak' }] })
      if (url === '/api/ai-attack-surface/pB/all') return ok({ runs: [{ run_id: 'rB', status: 'running', tool: 'pyrit' }] })
      if (url.endsWith('/status')) return ok({ run_id: url.split('/')[4], status: 'running' })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    const { result, rerender } = renderHook(({ projectId }) => useGauntlet(projectId), { initialProps: { projectId: 'pA' } })
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    const streamA = MockEventSource.instances.find((e) => e.url === '/api/ai-attack-surface/pA/rA/logs')!
    act(() => { streamA.emit('log', { log: 'A line', level: 'info' }) })
    nextFrame()
    expect(result.current.logs.map((l) => l.log)).toEqual(['A line'])
    expect(result.current.run?.run_id).toBe('rA')

    rerender({ projectId: 'pB' })
    expect(streamA.closed).toBe(true)
    expect(result.current.logs).toEqual([])
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(result.current.run?.run_id).toBe('rB')
    expect(MockEventSource.instances.some((e) => e.url === '/api/ai-attack-surface/pB/rB/logs')).toBe(true)

    const pollsOfA = () => fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/ai-attack-surface/pA/rA/status')).length
    const before = pollsOfA()
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    expect(pollsOfA()).toBe(before)
  })

  test('Stop on B never targets A\'s run', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === '/api/ai-attack-surface/pA/all') return ok({ runs: [{ run_id: 'rA', status: 'running', tool: 'garak' }] })
      if (url === '/api/ai-attack-surface/pB/all') return ok({ runs: [] })
      return ok({ run_id: 'rA', status: 'running' })
    })
    vi.stubGlobal('fetch', fetchMock)
    const { result, rerender } = renderHook(({ projectId }) => useAiAttackSurface(projectId), { initialProps: { projectId: 'pA' } })
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(result.current.run?.run_id).toBe('rA')

    rerender({ projectId: 'pB' })
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(result.current.run).toBeNull()
    await act(async () => { await result.current.stop() })
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/stop'))).toBe(false)
  })

  test('an answer for A that arrives after the switch is dropped', async () => {
    let answerA: (r: Response) => void = () => {}
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url === '/api/ai-attack-surface/pA/findings') return new Promise<Response>((r) => { answerA = r })
      if (url === '/api/ai-attack-surface/pB/findings') return Promise.resolve(ok({ findings: [{ id: 'fB' }] }))
      return Promise.resolve(ok({ runs: [] }))
    }))
    const { result, rerender } = renderHook(({ projectId }) => useAiAttackSurface(projectId), { initialProps: { projectId: 'pA' } })
    let loadA: Promise<void> = Promise.resolve()
    act(() => { loadA = result.current.loadFindings() })
    rerender({ projectId: 'pB' })
    await act(async () => { await result.current.loadFindings() })
    expect(result.current.findings.map((f) => f.id)).toEqual(['fB'])
    await act(async () => { answerA(ok({ findings: [{ id: 'fA' }] })); await loadA })
    expect(result.current.findings.map((f) => f.id)).toEqual(['fB'])
  })

  test('a dropped stream no longer reads as attached, so the run can be re-attached', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => (url.endsWith('/all')
      ? ok({ runs: [{ run_id: 'r1', status: 'running', tool: 'garak' }] })
      : ok({ run_id: 'r1', status: 'running' }))))
    const { result } = renderHook(() => useAiAttackSurface('p1'))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(MockEventSource.instances).toHaveLength(1)
    await act(async () => { MockEventSource.instances[0].onerror?.() })
    await act(async () => { await result.current.reconnect() })
    expect(MockEventSource.instances).toHaveLength(2)
    expect(MockEventSource.instances[1].url).toBe('/api/ai-attack-surface/p1/r1/logs')
  })
})

/**
 * AAS-3: the status poll beside the log stream was a bare 3 s setInterval: it ran in a hidden tab,
 * fired again while the previous call had not answered, and ran for the whole page life. It is now
 * a Live query keyed by project and run that polls only while the run is live and the tab shown.
 */
describe('the status poll', () => {
  const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  let statusAnswer: () => Response | Promise<Response>
  let fetchMock: ReturnType<typeof vi.fn>
  const polls = () => fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/r1/status')).length

  beforeEach(() => {
    statusAnswer = () => ok({ run_id: 'r1', status: 'running' })
    fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/start')) return ok({ run_id: 'r1', status: 'running', tool: 'garak' })
      if (url.endsWith('/r1/status')) return statusAnswer()
      if (url.endsWith('/all')) return ok({ runs: [] })
      return ok({ findings: [] })
    })
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })
  })

  async function launched() {
    const hook = renderHook(() => useAiAttackSurface('p1'))
    await act(async () => {
      await hook.result.current.launch({ tool: 'garak', targets: [], bounds: {}, roe_confirmed: true })
    })
    return hook
  }

  test('polls a live run on each tick, starting from the launch answer', async () => {
    const { result } = await launched()
    expect(result.current.run?.status).toBe('running')
    expect(polls()).toBe(0)
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL) })
    expect(polls()).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS) })
    expect(polls()).toBe(2)
  })

  test('stops once the run is over', async () => {
    statusAnswer = () => ok({ run_id: 'r1', status: 'completed' })
    const { result } = await launched()
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL) })
    expect(result.current.run?.status).toBe('completed')
    const after = polls()
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS * 6) })
    expect(polls()).toBe(after)
  })

  test('is not polled at all with no run in flight', async () => {
    renderHook(() => useAiAttackSurface('p1'))
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS * 6) })
    expect(fetchMock.mock.calls.filter(([u]) => String(u).includes('/status'))).toEqual([])
  })

  test('skips its ticks while the tab is hidden, and reads at once when it is shown again', async () => {
    await launched()
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true })
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS * 6) })
    expect(polls()).toBe(0)
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true })
    await act(async () => {
      window.dispatchEvent(new Event('visibilitychange'))
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(polls()).toBe(1)
  })

  test('never stacks a tick on a call still waiting for its answer', async () => {
    let answer: (r: Response) => void = () => {}
    statusAnswer = () => new Promise<Response>((resolve) => { answer = resolve })
    await launched()
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS * 4) })
    expect(polls()).toBe(1)
    await act(async () => { answer(ok({ run_id: 'r1', status: 'running' })); await vi.advanceTimersByTimeAsync(0) })
  })

  test('a stop freezes the poll, and its answer is the state shown', async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.endsWith('/start')) return ok({ run_id: 'r1', status: 'running', tool: 'garak' })
      if (url.endsWith('/stop')) return ok({ run_id: 'r1', status: 'idle', tool: 'garak' })
      if (url.endsWith('/r1/status')) return statusAnswer()
      return ok({ findings: [] })
    })
    const { result } = await launched()
    await act(async () => { await result.current.stop() })
    expect(result.current.run?.status).toBe('idle')
    await act(async () => { await vi.advanceTimersByTimeAsync(LIVE_ACTIVE_POLL_MS * 4) })
    expect(polls()).toBe(0)
    expect(result.current.run?.status).toBe('idle')
  })
})
