/**
 * The Logs tab's list (LOGS_MANAGEMENT §7.3): fetched once, polled every 10 s only while an entry is
 * still being written, never after unmount (the request in flight is aborted), and a failed poll
 * keeps the last list on screen with its error.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/useProjectLogs.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { LOGS_POLL_MS, useProjectLogs } from './useProjectLogs'
import { STEM_A, entry, jsonResponse, projectLogs } from './__testing__/logEntries'

const RUNNING = projectLogs([entry({ group: 'recon', stem: STEM_A, status: 'running', inUse: true, finishedAt: null })])
const DONE = projectLogs([entry({ group: 'recon', stem: STEM_A })])

let fetchMock: ReturnType<typeof vi.fn>
const flush = () => act(async () => { await vi.advanceTimersByTimeAsync(0) })
const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

beforeEach(() => {
  vi.useFakeTimers()
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('useProjectLogs', () => {
  test('reads the project\'s list from its route', async () => {
    fetchMock.mockResolvedValue(jsonResponse(DONE))
    const { result } = renderHook(() => useProjectLogs('p1'))
    expect(result.current.loading).toBe(true)
    await flush()
    expect(fetchMock.mock.calls[0][0]).toBe('/api/projects/p1/logs')
    expect(result.current.logs?.entries.map((e) => e.id)).toEqual([`recon/${STEM_A}`])
    expect(result.current.loading).toBe(false)
  })

  test('polls every 10 s while an entry runs, and stops once none does', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(RUNNING))
      .mockResolvedValueOnce(jsonResponse(RUNNING))
      .mockResolvedValue(jsonResponse(DONE))
    const { result } = renderHook(() => useProjectLogs('p1'))
    await flush()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await wait(LOGS_POLL_MS - 1)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await wait(1)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await wait(LOGS_POLL_MS)
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(result.current.logs?.entries[0].status).toBe('completed')
    await wait(LOGS_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  test('never polls a list where nothing runs', async () => {
    fetchMock.mockResolvedValue(jsonResponse(DONE))
    renderHook(() => useProjectLogs('p1'))
    await flush()
    await wait(LOGS_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('stops on unmount: the request in flight is aborted and no poll follows', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(RUNNING))
    const { unmount } = renderHook(() => useProjectLogs('p1'))
    await flush()
    let signal: AbortSignal | undefined
    fetchMock.mockImplementation((_url: string, init?: RequestInit) => {
      signal = init?.signal ?? undefined
      return new Promise(() => {})
    })
    await wait(LOGS_POLL_MS)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(signal?.aborted).toBe(false)
    unmount()
    expect(signal?.aborted).toBe(true)
    await wait(LOGS_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  test('a failed poll keeps the last list, shows the route\'s error, and polls on while it ran', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(RUNNING))
      .mockResolvedValueOnce(jsonResponse({ error: 'The log archive is unavailable', code: 'logs_unavailable' }, 503))
      .mockResolvedValue(jsonResponse(DONE))
    const { result } = renderHook(() => useProjectLogs('p1'))
    await flush()
    await wait(LOGS_POLL_MS)
    expect(result.current.error).toBe('The log archive is unavailable (logs_unavailable · HTTP 503)')
    expect(result.current.logs?.entries).toHaveLength(1)
    await wait(LOGS_POLL_MS)
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(result.current.error).toBeNull()
  })
})

// The shipped bound: a change to it must be deliberate.
describe('the list\'s limit', () => {
  test('it polls every 10 s while an entry runs', () => {
    expect(LOGS_POLL_MS).toBe(10_000)
  })
})
