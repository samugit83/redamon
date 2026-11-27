/**
 * The Logs tab (LOGS_MANAGEMENT §7.3): a `?view=logs&log=<group>/<stem>` link opens that entry in
 * the viewer (an unknown or malformed id just opens the tab); the empty state says older scans have
 * no saved log; an archive that is not running is said so; the group chips filter; and the zip and
 * the delete send exactly the selected ids, the delete only after a confirmation that names how
 * many go and that the record of who ran what goes with them. A download or zip still in flight when
 * the view goes is aborted, and never hands a file to the browser afterwards.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/LogsView.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react'
import type { ProjectLogs } from '@/lib/logs/types'
import { STEM_A, STEM_B, entry, jsonResponse, projectLogs, textResponse } from './__testing__/logEntries'

const ui = vi.hoisted(() => ({
  alertError: vi.fn(),
  alertWarning: vi.fn(),
  dangerConfirm: vi.fn(),
  success: vi.fn(),
}))
vi.mock('@/components/ui', async () => ({
  useAlertModal: () => ({ alertError: ui.alertError, alertWarning: ui.alertWarning, dangerConfirm: ui.dangerConfirm }),
  useToast: () => ({ success: ui.success }),
  CopyButton: ({ text }: { text: string }) => <span data-testid="copy">{text}</span>,
  WikiInfoButton: (await vi.importActual<typeof import('@/components/ui/WikiInfoButton')>('@/components/ui/WikiInfoButton')).WikiInfoButton,
}))
vi.mock('@/hooks/useRefusal', () => ({ useRefusal: () => null }))

import { LogsView } from './LogsView'

const RECON = entry({ group: 'recon', stem: STEM_A, runId: 'run-aaaa1111' })
const GVM = entry({ group: 'gvm', stem: STEM_B, startedAt: '2026-11-25T08:00:00Z', finishedAt: '2026-11-25T08:05:00Z' })

let list: ProjectLogs
type Fetch = (url: string, init?: RequestInit) => Promise<Response>
let fetchMock: ReturnType<typeof vi.fn<Fetch>>
const calls = (method: string, suffix: string) =>
  fetchMock.mock.calls.filter((c) => String(c[1]?.method ?? 'GET') === method && String(c[0]).endsWith(suffix))

beforeEach(() => {
  vi.clearAllMocks()
  list = projectLogs([RECON, GVM])
  fetchMock = vi.fn<Fetch>(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (method === 'GET' && url === '/api/projects/p1/logs') return jsonResponse(list)
    if (method === 'GET' && url.includes('?tail=')) return textResponse('[+] saved line\n', 15)
    if (method === 'GET' && url.endsWith('/download?bundle=0')) {
      return new Response('log-bytes', { status: 200, headers: { 'Content-Disposition': `attachment; filename="${STEM_A}.log"` } })
    }
    if (method === 'POST' && url === '/api/projects/p1/logs/zip') {
      return new Response('zip-bytes', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="logs_p1.zip"' } })
    }
    if (method === 'DELETE' && url === '/api/projects/p1/logs') {
      return jsonResponse({ deleted: [RECON.id], refused: [{ id: GVM.id, reason: 'not_found' }] })
    }
    throw new Error(`unexpected ${method} ${url}`)
  })
  vi.stubGlobal('fetch', fetchMock)
  URL.createObjectURL = vi.fn(() => 'blob:file')
  URL.revokeObjectURL = vi.fn()
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const viewerRegion = () => screen.queryByRole('region', { name: /^(Recon|GVM) · / })
const rowOf = (id: string) => document.querySelector(`tr[data-log-id="${id}"]`) as HTMLElement

describe('the deep link', () => {
  test('?view=logs&log=recon/<stem> opens that entry in the viewer', async () => {
    render(<LogsView projectId="p1" initialLog={{ id: RECON.id }} />)
    await waitFor(() => expect(viewerRegion()).not.toBeNull())
    expect(viewerRegion()).toHaveAccessibleName('Recon · Full · run-aaaa')
    await waitFor(() => expect(screen.getByText('[+] saved line')).toBeInTheDocument())
    expect(calls('GET', `/logs/recon/${STEM_A}?tail=5000`)).toHaveLength(1)
  })

  test('an id the list does not hold, or none, just opens the tab', async () => {
    render(<LogsView projectId="p1" initialLog={{ id: 'recon/20200101T000000Z_gone' }} />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    expect(viewerRegion()).toBeNull()
    cleanup()
    render(<LogsView projectId="p1" initialLog={{ id: null }} />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    expect(viewerRegion()).toBeNull()
  })
})

describe('the tab', () => {
  test('the header links the Logs wiki page, in a new tab', async () => {
    list = projectLogs([])
    render(<LogsView projectId="p1" />)
    const link = await screen.findByRole('link', { name: 'Open the Logs wiki page' })
    expect(link).toHaveAttribute('href', 'https://github.com/samugit83/redamon/wiki/Logs')
    expect(link).toHaveAttribute('target', '_blank')
    expect(link).toHaveAttribute('rel', 'noopener noreferrer')
  })

  test('the empty state says scans run before log saving have no saved log', async () => {
    list = projectLogs([])
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(screen.getByText('No saved logs yet')).toBeInTheDocument())
    expect(screen.getByText(/run before log saving was added have no saved log/)).toBeInTheDocument()
  })

  test('an archive that is not running is said so; the disk use and the folder are shown', async () => {
    list = projectLogs([RECON], { available: false, usageBytes: 3 * 1024 * 1024 })
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(screen.getByText(/log archive is not available on this server/)).toBeInTheDocument())
    expect(screen.getByText('3.0 MB on disk · 1 entry')).toBeInTheDocument()
    expect(screen.getAllByTestId('copy').map((c) => c.textContent)).toContain('logs/projects/p1/')
  })

  test('a group chip shows only that group', async () => {
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(screen.getByRole('group', { name: 'Log group' })).getByRole('button', { name: /^GVM/ }))
    expect(rowOf(RECON.id)).toBeNull()
    expect(rowOf(GVM.id)).not.toBeNull()
  })

  test('a row\'s download asks the entry\'s own download route and saves what it answers', async () => {
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    const saved: string[] = []
    vi.mocked(HTMLAnchorElement.prototype.click).mockImplementation(function (this: HTMLAnchorElement) { saved.push(this.download) })
    fireEvent.click(within(rowOf(RECON.id)).getByRole('button', { name: /^Download / }))
    await waitFor(() => expect(saved).toEqual([`${STEM_A}.log`]))
    expect(calls('GET', `/logs/recon/${STEM_A}/download?bundle=0`)).toHaveLength(1)
    expect(ui.alertError).not.toHaveBeenCalled()
  })
})

describe('zip and delete', () => {
  test('the zip posts the selected ids', async () => {
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(rowOf(GVM.id)).getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Download selected/ }))
    await waitFor(() => expect(calls('POST', '/logs/zip')).toHaveLength(1))
    expect(JSON.parse(String(calls('POST', '/logs/zip')[0][1]?.body))).toEqual({ ids: [GVM.id] })
    await waitFor(() => expect(HTMLAnchorElement.prototype.click).toHaveBeenCalled())
    expect(ui.alertError).not.toHaveBeenCalled()
  })

  test('the delete confirms how many go and what goes with them, sends the ids, reports refusals, refreshes', async () => {
    ui.dangerConfirm.mockResolvedValue(true)
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select every log shown' }))
    fireEvent.click(screen.getByRole('button', { name: /Delete selected/ }))
    await waitFor(() => expect(calls('DELETE', '/api/projects/p1/logs')).toHaveLength(1))
    const message = String(ui.dangerConfirm.mock.calls[0][0])
    expect(message).toContain('Delete 2 logs?')
    expect(message).toContain('the record of who ran what goes with them')
    expect(JSON.parse(String(calls('DELETE', '/api/projects/p1/logs')[0][1]?.body))).toEqual({ ids: [RECON.id, GVM.id] })
    await waitFor(() => expect(ui.success).toHaveBeenCalledWith('Deleted 1 log.'))
    expect(ui.alertWarning.mock.calls[0][0]).toBe('1 log was not deleted: 1 not found (already deleted, or not one you may read).')
    await waitFor(() => expect(calls('GET', '/api/projects/p1/logs')).toHaveLength(2))
  })

  test('a delete that is not confirmed sends nothing', async () => {
    ui.dangerConfirm.mockResolvedValue(false)
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(rowOf(RECON.id)).getByRole('button', { name: /^Delete / }))
    await waitFor(() => expect(ui.dangerConfirm).toHaveBeenCalled())
    expect(String(ui.dangerConfirm.mock.calls[0][0])).toContain('Delete 1 log?')
    expect(calls('DELETE', '/api/projects/p1/logs')).toHaveLength(0)
  })

  test('a whole-call refusal (every chat still running) is shown in the route\'s words', async () => {
    ui.dangerConfirm.mockResolvedValue(true)
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if ((init?.method ?? 'GET') === 'DELETE') {
        return jsonResponse({ error: 'These chats are still running: stop the agent before deleting their logs.', code: 'log_in_use' }, 409)
      }
      return jsonResponse(list)
    })
    render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(rowOf(RECON.id)).getByRole('button', { name: /^Delete / }))
    await waitFor(() => expect(ui.alertError).toHaveBeenCalled())
    expect(ui.alertError.mock.calls[0][0])
      .toBe('These chats are still running: stop the agent before deleting their logs. (log_in_use · HTTP 409)')
  })
})

describe('leaving the view', () => {
  /** The next call of `method` to a URL ending in `suffix` hangs until answered; its signal is kept. */
  function hold(method: string, suffix: string) {
    const held: { signal?: AbortSignal; answer: (res: Response) => void } = { answer: () => {} }
    const fallback = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if ((init?.method ?? 'GET') !== method || !url.endsWith(suffix)) return fallback(url, init)
      held.signal = init?.signal ?? undefined
      return new Promise<Response>((resolve) => { held.answer = resolve })
    })
    return held
  }

  test('aborts a zip in flight; its late answer saves nothing and reports nothing', async () => {
    const zip = hold('POST', '/logs/zip')
    const { unmount } = render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(rowOf(RECON.id)).getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Download selected/ }))
    await waitFor(() => expect(zip.signal).toBeDefined())
    expect(zip.signal!.aborted).toBe(false)
    unmount()
    expect(zip.signal!.aborted).toBe(true)
    zip.answer(new Response('zip-bytes', { status: 200 }))
    await new Promise((r) => setTimeout(r, 20))
    expect(HTMLAnchorElement.prototype.click).not.toHaveBeenCalled()
    expect(ui.alertError).not.toHaveBeenCalled()
  })

  test('aborts a single download in flight', async () => {
    const file = hold('GET', '/download?bundle=0')
    const { unmount } = render(<LogsView projectId="p1" />)
    await waitFor(() => expect(rowOf(RECON.id)).not.toBeNull())
    fireEvent.click(within(rowOf(RECON.id)).getByRole('button', { name: /^Download / }))
    await waitFor(() => expect(file.signal).toBeDefined())
    unmount()
    expect(file.signal!.aborted).toBe(true)
    file.answer(new Response('log-bytes', { status: 200 }))
    await new Promise((r) => setTimeout(r, 20))
    expect(HTMLAnchorElement.prototype.click).not.toHaveBeenCalled()
    expect(ui.alertError).not.toHaveBeenCalled()
  })
})
