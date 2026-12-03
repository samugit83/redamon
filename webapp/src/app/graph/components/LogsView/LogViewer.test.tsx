/**
 * The saved-log viewer (LOGS_MANAGEMENT §7.3): it opens on the log's tail, follows a running entry
 * by polling `?offset=` from the route's `X-Log-Next-Offset` every 3 s and stops once the entry
 * ended (after one last read), holds at most `maxLines` lines and says so when it cut, loads earlier
 * lines by byte offset, and starts again from the tail when the file was rotated under it.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/LogViewer.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, cleanup, fireEvent } from '@testing-library/react'
import type { LogEntry } from '@/lib/logs/types'
import { STEM_A, entry, jsonResponse, textResponse } from './__testing__/logEntries'

vi.mock('@/components/ui', () => ({
  CopyButton: ({ text }: { text: string }) => <span data-testid="copy">{text}</span>,
}))

import { LogViewer, TAIL_POLL_MS, VIEWER_MAX_LINES } from './LogViewer'

const BASE = `/api/projects/p1/logs/recon/${STEM_A}`
const FINISHED = entry({ group: 'recon', stem: STEM_A, runId: 'run-aaaa1111' })
const RUNNING: LogEntry = { ...FINISHED, status: 'running', inUse: true, finishedAt: null }

let fetchMock: ReturnType<typeof vi.fn>
const urls = () => fetchMock.mock.calls.map((c) => String(c[0]))
const flush = () => act(async () => { await vi.advanceTimersByTimeAsync(0) })
const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const messages = () => [...document.querySelectorAll('.logMessage')].map((m) => m.textContent)

function viewer(e: LogEntry, maxLines?: number) {
  return render(
    <LogViewer projectId="p1" entry={e} onClose={vi.fn()} onDownload={vi.fn()} {...(maxLines ? { maxLines } : {})} />,
  )
}

beforeEach(() => {
  vi.useFakeTimers()
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('LogViewer', () => {
  test('the detail state: oversize is named as over the cap and not served; no detail says nothing', async () => {
    fetchMock.mockResolvedValue(textResponse('one\n', 4))
    viewer({ ...FINISHED, detail: 'oversize' })
    await flush()
    expect(screen.getByText(/Verbose \/ Debug detail over the size cap, not served/)).toBeInTheDocument()
    cleanup()
    viewer(FINISHED)
    await flush()
    expect(screen.queryByText(/Verbose \/ Debug detail/)).toBeNull()
  })

  test('a finished entry: its tail, scan stamps split off, levels coloured, never polled', async () => {
    const text = '2026-11-26T19:01:12.123456789Z [!] boom\n2026-11-26T19:01:13.000000000Z [+] ok\n'
    fetchMock.mockResolvedValueOnce(textResponse(text, new TextEncoder().encode(text).length))
    viewer(FINISHED)
    await flush()
    expect(urls()).toEqual([`${BASE}?tail=5000`])
    expect(screen.getByRole('region', { name: /Recon · Full · run-aaaa/ })).toBeInTheDocument()
    expect(messages()).toEqual(['[!] boom', '[+] ok'])
    const rows = document.querySelectorAll('.logLine')
    expect(rows[0].className).toContain('logError')
    expect(rows[0].querySelector('.logTimestamp')).not.toBeNull()
    expect(rows[1].className).toContain('logSuccess')
    // The tail started at byte 0: the whole log is shown, so nothing earlier to load.
    expect(screen.queryByRole('button', { name: /Load earlier/ })).toBeNull()
    expect(screen.getByTestId('copy').textContent).toBe(`logs/projects/p1/recon/${STEM_A}.log`)
    await wait(TAIL_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('a running entry is followed from where its text ends, and the tail stops once it finished', async () => {
    fetchMock
      .mockResolvedValueOnce(textResponse('one\ntwo\n', 8))
      .mockResolvedValueOnce(textResponse('three\n', 14))
      .mockResolvedValueOnce(textResponse('four\n', 19))
      .mockResolvedValueOnce(textResponse('five\n', 24))
    const { rerender } = viewer(RUNNING)
    await flush()
    await wait(TAIL_POLL_MS)
    expect(urls()[1]).toBe(`${BASE}?offset=8`)
    await wait(TAIL_POLL_MS)
    expect(urls()[2]).toBe(`${BASE}?offset=14`)
    expect(messages()).toEqual(['one', 'two', 'three', 'four'])

    rerender(<LogViewer projectId="p1" entry={FINISHED} onClose={vi.fn()} onDownload={vi.fn()} />)
    await flush()
    // One last read picks up what was written between the last poll and the end.
    expect(urls()[3]).toBe(`${BASE}?offset=19`)
    expect(messages()).toEqual(['one', 'two', 'three', 'four', 'five'])
    await wait(TAIL_POLL_MS * 10)
    expect(fetchMock).toHaveBeenCalledTimes(4)
  })

  test('holds at most maxLines lines, the oldest dropped, and says it cut', async () => {
    fetchMock
      .mockResolvedValueOnce(textResponse('l1\nl2\n', 6))
      .mockResolvedValueOnce(textResponse('l3\nl4\nl5\n', 15))
      .mockResolvedValue(textResponse('', 15))
    viewer(RUNNING, 3)
    await flush()
    expect(screen.queryByText(/older ones are left out/)).toBeNull()
    await wait(TAIL_POLL_MS)
    expect(messages()).toEqual(['l3', 'l4', 'l5'])
    expect(screen.getByText(/Showing at most 3 lines: older ones are left out/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Load earlier/ })).toBeNull()
  })

  test('loads earlier lines by byte offset, leaving a partial first line for the next click', async () => {
    const end = 2_000_000
    fetchMock
      .mockResolvedValueOnce(textResponse('c\nd\n', end))
      .mockResolvedValueOnce(textResponse('tial\nb\n', end - 4))
    viewer(FINISHED)
    await flush()
    const start = end - 4
    const from = start - 1024 * 1024
    fireEvent.click(screen.getByRole('button', { name: /Load earlier/ }))
    await flush()
    expect(urls()[1]).toBe(`${BASE}?offset=${from}&limit=${start - from}`)
    expect(messages()).toEqual(['b', 'c', 'd'])
    // Still not at byte 0: another click can go on.
    expect(screen.getByRole('button', { name: /Load earlier/ })).toBeInTheDocument()
  })

  test('with more held lines than a page, the file\'s earlier text is one click away, and what it loads is drawn', async () => {
    const held = Array.from({ length: 1_200 }, (_, i) => `held ${i}`)
    const tail = held.join('\n') + '\n'
    const end = 5_000_000
    fetchMock
      .mockResolvedValueOnce(textResponse(tail, end))
      .mockResolvedValueOnce(textResponse('cut\nolder 1\nolder 2\n', end - tail.length))
    viewer(FINISHED)
    await flush()
    // Only the newest page is drawn, and the file's earlier text does not wait for the rest of it.
    expect(messages()).toHaveLength(500)
    expect(screen.getByRole('button', { name: /Show 500 earlier lines/ })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Load earlier lines/ }))
    await flush()
    const shown = messages()
    expect(shown.slice(0, 3)).toEqual(['older 1', 'older 2', 'held 0'])
    expect(shown).toHaveLength(1_202)
    expect(shown.at(-1)).toBe('held 1199')
    expect(screen.queryByRole('button', { name: /earlier lines \(/ })).toBeNull()
    expect(screen.getByRole('button', { name: /Load earlier lines/ })).toBeInTheDocument()
  })

  test('a file rotated under the tail is read again from its tail', async () => {
    fetchMock
      .mockResolvedValueOnce(textResponse('old\n', 100))
      .mockResolvedValueOnce(textResponse('', 100))
      .mockResolvedValueOnce(textResponse('x\n', 20))
      .mockResolvedValueOnce(textResponse('new\n', 20))
      .mockResolvedValue(textResponse('', 20))
    viewer(RUNNING)
    await flush()
    await wait(TAIL_POLL_MS)
    expect(urls().slice(1, 4)).toEqual([`${BASE}?offset=100`, `${BASE}?tail=1`, `${BASE}?tail=5000`])
    expect(messages()).toEqual(['new'])
    expect(screen.getByText(/rotated while it was followed/)).toBeInTheDocument()
  })

  test('a refused read shows the route\'s own words', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'Log not found', code: 'not_found' }, 404))
    viewer(FINISHED)
    await flush()
    expect(screen.getByRole('alert').textContent).toBe('Log not found (not_found · HTTP 404)')
  })

  test('a running entry whose first read failed is read again every 3 s until it works, then followed', async () => {
    const down = () => jsonResponse({ error: 'The log archive is unavailable', code: 'logs_unavailable' }, 503)
    fetchMock
      .mockResolvedValueOnce(down())
      .mockResolvedValueOnce(down())
      .mockResolvedValueOnce(textResponse('one\n', 4))
      .mockResolvedValueOnce(textResponse('two\n', 8))
    viewer(RUNNING)
    await flush()
    expect(screen.getByRole('alert').textContent)
      .toBe('The log archive is unavailable (logs_unavailable · HTTP 503) Trying again every 3 s while it runs.')
    await wait(TAIL_POLL_MS - 1)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await wait(1)
    expect(urls()).toEqual([`${BASE}?tail=5000`, `${BASE}?tail=5000`])
    await wait(TAIL_POLL_MS)
    expect(urls()[2]).toBe(`${BASE}?tail=5000`)
    expect(messages()).toEqual(['one'])
    expect(screen.queryByRole('alert')).toBeNull()
    await wait(TAIL_POLL_MS)
    expect(urls()[3]).toBe(`${BASE}?offset=4`)
    expect(messages()).toEqual(['one', 'two'])
  })

  test('a failed first read is not retried for a finished entry, nor once a running one ended', async () => {
    fetchMock.mockResolvedValue(jsonResponse({ error: 'Log not found', code: 'not_found' }, 404))
    viewer(FINISHED)
    await flush()
    await wait(TAIL_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    cleanup()
    fetchMock.mockClear()

    const { rerender } = viewer(RUNNING)
    await flush()
    rerender(<LogViewer projectId="p1" entry={FINISHED} onClose={vi.fn()} onDownload={vi.fn()} />)
    await wait(TAIL_POLL_MS * 5)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('search and the level filter narrow what is shown, not what is held', async () => {
    fetchMock.mockResolvedValueOnce(textResponse('[!] bad thing\n[+] good thing\nplain\n', 35))
    viewer(FINISHED)
    await flush()
    fireEvent.change(screen.getByRole('combobox', { name: 'Level' }), { target: { value: 'error' } })
    expect(messages()).toEqual(['[!] bad thing'])
    fireEvent.change(screen.getByRole('combobox', { name: 'Level' }), { target: { value: 'all' } })
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search this log' }), { target: { value: 'GOOD' } })
    expect(messages()).toEqual(['[+] good thing'])
    expect(screen.getByText('1 of 3 lines')).toBeInTheDocument()
  })
})

// The shipped bounds: a change to one, or a default that stops bounding, must be deliberate.
describe('the viewer\'s limits', () => {
  test('it follows every 3 s and holds at most 20,000 lines', () => {
    expect(TAIL_POLL_MS).toBe(3_000)
    expect(VIEWER_MAX_LINES).toBe(20_000)
  })

  test('without a maxLines prop it caps at VIEWER_MAX_LINES', async () => {
    let answer: (res: Response) => void = () => {}
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => { answer = resolve }))
    viewer(FINISHED)
    // Filter every line out first, so the test does not lay out 20,000 rows.
    fireEvent.change(screen.getByRole('combobox', { name: 'Level' }), { target: { value: 'error' } })
    const text = 'x\n'.repeat(VIEWER_MAX_LINES + 1)
    answer(textResponse(text, text.length))
    await flush()
    expect(screen.getByText(`0 of ${(20_000).toLocaleString()} lines`)).toBeInTheDocument()
    expect(screen.getByText(new RegExp(`Showing at most ${(20_000).toLocaleString()} lines`))).toBeInTheDocument()
  })
})
