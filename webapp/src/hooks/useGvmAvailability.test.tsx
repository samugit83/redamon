/**
 * GVM availability is read once per session for the graph toolbar and the project form's scan
 * cluster (Static): an installed or absent GVM is kept, an orchestrator that could not tell or a
 * failed read is shown with its cause and asked again by the next reader.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useGvmAvailability.test.tsx
 */
import { afterEach, describe, expect, test, vi } from 'vitest'
import { cleanup, waitFor } from '@testing-library/react'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { GVM_NOT_INSTALLED } from '@/components/scans/scanErrors'
import { useGvmAvailability } from './useGvmAvailability'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const answer = (status: number, body: unknown) => vi.fn(async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }))

describe('useGvmAvailability', () => {
  test('assumed available until the answer, then two readers share one request', async () => {
    const fetchMock = answer(200, { available: false, reason: 'gvm_absent' })
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => [useGvmAvailability(true), useGvmAvailability(true)])
    expect(result.current[0]).toEqual({ available: true, reason: '' })
    await waitFor(() => expect(result.current[0]).toEqual({ available: false, reason: GVM_NOT_INSTALLED }))
    expect(result.current[1]).toEqual(result.current[0])
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('not asked while not enabled', async () => {
    const fetchMock = answer(200, { available: true })
    vi.stubGlobal('fetch', fetchMock)
    const { result } = renderHook(() => useGvmAvailability(false))
    await new Promise((r) => setTimeout(r, 10))
    expect(fetchMock).not.toHaveBeenCalled()
    expect(result.current.available).toBe(true)
  })

  test('the availability route itself failing is "unknown", with its status', async () => {
    vi.stubGlobal('fetch', answer(502, '<html>'))
    const { result } = renderHook(() => useGvmAvailability(true))
    await waitFor(() => expect(result.current).toEqual({ available: false, reason: 'GVM availability unknown (non_json_response · HTTP 502)' }))
  })

  test('no answer at all is a network error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch') }))
    const { result } = renderHook(() => useGvmAvailability(true))
    await waitFor(() => expect(result.current).toEqual({ available: false, reason: 'GVM availability unknown (network_error)' }))
  })

  test('an orchestrator that could not tell says why, and the next reader asks again', async () => {
    const fetchMock = answer(200, { available: false, reason: 'orchestrator_unreachable', cause: 'ECONNREFUSED' })
    vi.stubGlobal('fetch', fetchMock)
    const first = renderHook(() => useGvmAvailability(true))
    await waitFor(() => expect(first.result.current.reason).toBe(
      'GVM availability unknown: the recon orchestrator did not report it (orchestrator_unreachable · ECONNREFUSED)'))
    fetchMock.mockImplementation(async () => new Response(JSON.stringify({ available: true }), { status: 200 }))
    const second = renderHook(() => useGvmAvailability(true), { queryClient: first.queryClient })
    await waitFor(() => expect(second.result.current).toEqual({ available: true, reason: '' }))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })
})
