/**
 * Pausing a recon container goes through Docker's cgroup freeze, which can take
 * several seconds. The button has to react on click, not when the freeze lands,
 * so pauseRecon() flips the status to 'pausing' optimistically (same trick
 * stopRecon() uses for 'stopping') and status reads are ignored until the
 * request resolves.
 *
 * Run: npx vitest run src/hooks/useReconStatus.pause.test.tsx
 */

import { describe, test, expect, afterEach, beforeEach, vi } from 'vitest'
import { renderHook, act, waitFor, cleanup } from '@testing-library/react'
import type { QueryClient } from '@tanstack/react-query'

import { useReconStatus } from './useReconStatus'
import type { ReconState } from '@/lib/recon-types'
import { isStatusRead, scanStatusAnswer, testQueryClient, withClient } from './__testing__/scanStatus'

const PROJECT_ID = 'proj-1'

function state(status: ReconState['status']): ReconState {
  return {
    project_id: PROJECT_ID,
    status,
    current_phase: 'Port Scanning',
    phase_number: 2,
    total_phases: 7,
    started_at: null,
    completed_at: null,
    error: null,
  } as ReconState
}

function jsonResponse(body: unknown) {
  return { ok: true, json: async () => body } as Response
}

/** The shared status read's answer with this recon state in it. */
const statusRead = (recon: ReconState) => jsonResponse(scanStatusAnswer({ recon }))

let client: QueryClient
beforeEach(() => { client = testQueryClient() })
afterEach(() => {
  cleanup()
  client.clear()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

const mount = () => renderHook(() => useReconStatus({ projectId: PROJECT_ID }), { wrapper: withClient(client) })

describe('useReconStatus pause transition', () => {
  test('flips to pausing on click and holds it until the freeze lands', async () => {
    let releasePause: (() => void) | null = null
    const pauseGate = new Promise<void>(resolve => { releasePause = resolve })

    let current: ReconState['status'] = 'running'
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/pause')) {
        await pauseGate
        current = 'paused'
        return jsonResponse(state('paused'))
      }
      return statusRead(state(current))
    })
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch)

    const { result } = mount()
    await waitFor(() => expect(result.current.state?.status).toBe('running'))

    let pausePromise: Promise<ReconState | null> | undefined
    act(() => { pausePromise = result.current.pauseRecon() })

    // Immediately after the click, before the orchestrator answers.
    expect(result.current.state?.status).toBe('pausing')

    // A status read landing mid-freeze must not revert the button to 'running'.
    const statusCalls = () => fetchMock.mock.calls.filter(c => isStatusRead(c[0], PROJECT_ID)).length
    const before = statusCalls()
    await act(async () => { await result.current.refetch() })
    expect(statusCalls()).toBe(before)
    expect(result.current.state?.status).toBe('pausing')

    // The read is shared: one another component (or the poll) makes still lands, and is not shown.
    await act(async () => { await client.refetchQueries() })
    expect(statusCalls()).toBe(before + 1)
    expect(result.current.state?.status).toBe('pausing')

    await act(async () => {
      releasePause?.()
      await pausePromise
    })

    expect(result.current.state?.status).toBe('paused')
  })

  test('a failed pause does not leave the button spinning forever', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith('/pause')) {
        return { ok: false, json: async () => ({ error: 'boom' }) } as Response
      }
      return statusRead(state('running'))
    })
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch)

    const { result } = mount()
    await waitFor(() => expect(result.current.state?.status).toBe('running'))

    await act(async () => { await result.current.pauseRecon() })
    expect(result.current.error).toBe('boom')

    // Status reads are unblocked again, so the next poll corrects the optimistic value.
    await act(async () => { await result.current.refetch() })
    expect(result.current.state?.status).toBe('running')
  })
})

describe('useReconStatus resume refusal (plan 12.5)', () => {
  // The orchestrator re-checks the RoE time window on resume: outside it the
  // answer is 403 with the same message a refused start gets, and the scan
  // stays paused. The page reads the message back to show it.
  const REFUSAL = 'RoE time window: current time 21:00 UTC is outside allowed window (09:00-18:00)'

  /** `resume` answers the resume; the status reads say `now`, as the orchestrator would after it. */
  function stub(resume: Response, now: ReconState['status'] = 'paused') {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => (
      url.endsWith('/resume') ? resume : statusRead(state(now))
    )) as unknown as typeof fetch)
  }

  test('a refused resume resolves to null and keeps the refusal readable', async () => {
    stub({ ok: false, status: 403, json: async () => ({ error: REFUSAL }) } as Response)
    const { result } = mount()
    await waitFor(() => expect(result.current.state?.status).toBe('paused'))

    let answer: ReconState | null = state('running')
    await act(async () => { answer = await result.current.resumeRecon() })
    expect(answer).toBeNull()
    expect(result.current.getLastResumeError()).toBe(`${REFUSAL} (HTTP 403)`)
    expect(result.current.state?.status).toBe('paused')
  })

  test('a resume that goes through clears the last refusal', async () => {
    stub({ ok: false, status: 403, json: async () => ({ error: REFUSAL }) } as Response)
    const { result } = mount()
    await waitFor(() => expect(result.current.state?.status).toBe('paused'))
    await act(async () => { await result.current.resumeRecon() })

    stub(jsonResponse(state('running')), 'running')
    await act(async () => { await result.current.resumeRecon() })
    expect(result.current.getLastResumeError()).toBeNull()
    expect(result.current.state?.status).toBe('running')
  })
})
