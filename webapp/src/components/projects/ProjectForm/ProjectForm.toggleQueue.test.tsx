/**
 * The workflow toggles' autosave (PROJ-3, and the write half of P1-3 / plan review R#1):
 *
 * - two quick toggles: one PUT at a time, the second carrying the version the first adopted, so the
 *   form's own first write never refuses the second (no 409, no "someone else" notice, no revert);
 * - toggles made in the same tick, or while a PUT is out, ride together in one PUT; the same switch
 *   off then on ends on;
 * - a PUT that fails does not stop the next one; a write by someone else still warns, as before;
 * - a saved toggle announces the row its PUT answered (announceProjectWrite), so the header's summary
 *   of the project, which a navigation no longer reads again, takes it; the form reads nothing back.
 *
 * The real form; fetch (a server that does the PUT's compare-and-swap on `updatedAt` when the request
 * arrives, and answers when the test says), the dynamic views (a stub that toggles as WorkflowView's
 * handleToggle does: updateField, then the autosave) and the project context are doubles.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'

type Toggle = (field: string, value: unknown) => void
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
// Every dynamic view renders nothing, except the workflow view, which toggles and shows two fields.
vi.mock('next/dynamic', () => ({
  default: () => (props: { onAutoSaveField?: Toggle; updateField?: Toggle; formData?: Record<string, unknown> }) => {
    if (!props.onAutoSaveField) return null
    const toggle = (field: string, value: boolean) => () => {
      props.updateField!(field, value)
      props.onAutoSaveField!(field, value)
    }
    return (
      <>
        <span data-testid="nmap">{String(props.formData?.nmapEnabled)}</span>
        <span data-testid="confirmation">{String(props.formData?.agentRequireToolConfirmation)}</span>
        <button type="button" onClick={toggle('nmapEnabled', false)}>nmap-off</button>
        <button type="button" onClick={toggle('nmapEnabled', true)}>nmap-on</button>
        <button type="button" onClick={toggle('agentRequireToolConfirmation', false)}>confirmation-off</button>
      </>
    )
  },
}))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'alice' }), useOptionalProject: () => ({ userId: 'alice' }) }))
vi.mock('@/hooks/useReconStatus', () => ({ default: () => ({ state: null }) }))
vi.mock('@/hooks/useScanControls', () => ({
  useScanControls: () => ({ otherScansOpen: false, gvm: {}, githubHunt: {}, trufflehog: { runs: [] }, supplyChain: {} }),
}))
vi.mock('@/components/scans/ScanActions', () => ({ ScanActions: () => null }))
vi.mock('@/app/graph/components/OtherScansModal/OtherScansModal', () => ({ OtherScansModal: () => null }))
vi.mock('@/hooks/useMultiPartialReconStatus', () => ({ useMultiPartialReconStatus: () => ({ runs: [], activeRuns: [], refetch: vi.fn() }) }))
vi.mock('@/hooks/useScanStartFailure', () => ({ useScanStartFailure: () => ({ handleStartFailure: vi.fn() }) }))
vi.mock('@/hooks/useDrawerOffsets', () => ({ useDrawerOffsets: () => {} }))
vi.mock('@/hooks/useMultiPartialReconSSE', () => ({ useMultiPartialReconSSE: () => ({ logsMap: {}, phaseMap: {}, clearLogsForRun: vi.fn() }) }))
vi.mock('@/hooks/useDetectedHostIp', () => ({ useDetectedHostIp: () => '' }))

import { ProjectForm } from './ProjectForm'
import { MINIMAL_DEFAULTS } from './formDefaults'
import { onProjectWrite } from '@/lib/projectVersion'

const V1 = '2026-10-12T10:00:00.000Z'
const version = (n: number) => new Date(Date.parse(V1) + n * 60_000).toISOString()
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const STALE_NOTICE = /Someone else changed this project/

const h = vi.hoisted(() => ({
  calls: [] as Array<{ url: string; method: string; body?: Record<string, unknown> }>,
  /** The project row as the server holds it. */
  row: {} as Record<string, unknown>,
  writes: 0,
  /** When set, each PUT's answer waits in `held` until the test releases it. */
  hold: false,
  held: [] as Array<() => void>,
  /** The status the next PUT fails with, once. */
  failNext: 0,
}))

beforeEach(() => {
  window.history.replaceState({}, '', '/projects/p1/settings')
  h.calls = []
  h.writes = 0
  h.hold = false
  h.held = []
  h.failNext = 0
  h.row = { id: 'p1', name: 'Lab', nmapEnabled: true, agentRequireToolConfirmation: true, updatedAt: V1 }
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    h.calls.push({ url, method, body })
    if (url === '/api/projects/p1' && method === 'PUT') {
      let answer: Response
      if (h.failNext) {
        answer = json(h.failNext, { error: 'Failed to update project', code: 'P1001' })
        h.failNext = 0
      } else if (body.updatedAt !== h.row.updatedAt) {
        answer = json(409, { error: 'This project changed since you opened it.', code: 'stale_save' })
      } else {
        h.row = { ...h.row, ...body, updatedAt: version(++h.writes) }
        answer = json(200, h.row)
      }
      if (!h.hold) return answer
      return new Promise<Response>(resolve => h.held.push(() => resolve(answer)))
    }
    if (url === '/api/projects/p1') return json(200, h.row)
    if (url.includes('/settings')) return json(200, {})
    return json(200, [])
  }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState({}, '', '/')
})

function draw() {
  const initialData = { ...MINIMAL_DEFAULTS, ...h.row, targetDomain: 'example.com' } as never
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ToastProvider>
        <AlertProvider>
          <ProjectForm mode="edit" initialData={initialData} onSubmit={vi.fn() as never} onCancel={vi.fn()} projectIdFromRoute="p1" />
        </AlertProvider>
      </ToastProvider>
    </QueryClientProvider>,
  )
}
const puts = () => h.calls.filter(c => c.method === 'PUT' && c.url === '/api/projects/p1')
const rowReads = () => h.calls.filter(c => c.method === 'GET' && c.url === '/api/projects/p1')
/** Answer the oldest PUT still waiting, and let the form take it. */
async function release() {
  await waitFor(() => expect(h.held.length).toBeGreaterThan(0))
  await act(async () => { h.held.shift()!() })
}

describe('quick toggles are saved one PUT at a time (PROJ-3)', () => {
  test('two toggles: the second waits for the first and carries its version; no 409, no revert', async () => {
    h.hold = true
    draw()
    fireEvent.click(screen.getByText('nmap-off'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    expect(puts()[0].body).toEqual({ nmapEnabled: false, updatedAt: V1 })
    fireEvent.click(screen.getByText('confirmation-off'))
    await act(async () => { await new Promise(r => setTimeout(r, 20)) })
    expect(puts()).toHaveLength(1)

    await release()
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1].body).toEqual({ agentRequireToolConfirmation: false, updatedAt: version(1) })
    await release()

    await waitFor(() => expect(h.row).toMatchObject({ nmapEnabled: false, agentRequireToolConfirmation: false }))
    expect(screen.getByTestId('nmap')).toHaveTextContent('false')
    expect(screen.getByTestId('confirmation')).toHaveTextContent('false')
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
    expect(rowReads()).toEqual([])
  })

  test('two toggles in the same tick ride together in one PUT', async () => {
    draw()
    fireEvent.click(screen.getByText('nmap-off'))
    fireEvent.click(screen.getByText('confirmation-off'))
    await waitFor(() => expect(h.row).toMatchObject({ nmapEnabled: false, agentRequireToolConfirmation: false }))
    expect(puts().map(p => p.body)).toEqual([{ nmapEnabled: false, agentRequireToolConfirmation: false, updatedAt: V1 }])
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
  })

  test('toggles made while a PUT is out ride together in the next one', async () => {
    h.hold = true
    draw()
    fireEvent.click(screen.getByText('nmap-off'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    fireEvent.click(screen.getByText('confirmation-off'))
    fireEvent.click(screen.getByText('nmap-on'))
    await release()
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1].body).toEqual({ agentRequireToolConfirmation: false, nmapEnabled: true, updatedAt: version(1) })
    await release()
    await waitFor(() => expect(h.row).toMatchObject({ nmapEnabled: true, agentRequireToolConfirmation: false }))
    expect(puts()).toHaveLength(2)
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
  })

  test('the same switch off, then on: the server and the form end on', async () => {
    h.hold = true
    draw()
    fireEvent.click(screen.getByText('nmap-off'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    fireEvent.click(screen.getByText('nmap-on'))
    await release()
    await release()
    await waitFor(() => expect(h.row.nmapEnabled).toBe(true))
    expect(screen.getByTestId('nmap')).toHaveTextContent('true')
    expect(puts().map(p => p.body?.nmapEnabled)).toEqual([false, true])
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
  })

  test('a PUT that fails does not stop the next one', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    h.hold = true
    h.failNext = 500
    draw()
    fireEvent.click(screen.getByText('nmap-off'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    fireEvent.click(screen.getByText('confirmation-off'))
    await release()
    expect(await screen.findByText(/Failed to update project/)).toBeInTheDocument()
    await release()
    await waitFor(() => expect(h.row.agentRequireToolConfirmation).toBe(false))
    expect(puts()[1].body).toEqual({ agentRequireToolConfirmation: false, updatedAt: V1 })
  })

  test("someone else's write still refuses the toggle, says so, and shows the server's value", async () => {
    h.row = { ...h.row, nmapEnabled: true }
    draw()
    // An MCP agent writes the row after the form loaded it.
    h.row = { ...h.row, updatedAt: version(30) }
    fireEvent.click(screen.getByText('nmap-off'))
    expect(await screen.findByText(STALE_NOTICE)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('nmap')).toHaveTextContent('true'))
  })
})

describe('a saved toggle announces the row it saved', () => {
  test('the header hears the new version with the whole row; the form reads nothing back', async () => {
    const heard: Array<[string, Record<string, unknown> | undefined]> = []
    const off = onProjectWrite('p1', (v, row) => { heard.push([v, row]) })
    draw()
    fireEvent.click(screen.getByText('confirmation-off'))
    await waitFor(() => expect(heard).toHaveLength(1))
    expect(heard[0][0]).toBe(version(1))
    expect(heard[0][1]).toMatchObject({ id: 'p1', agentRequireToolConfirmation: false, updatedAt: version(1) })
    expect(rowReads()).toEqual([])
    expect(puts()).toHaveLength(1)
    off()
  })
})
