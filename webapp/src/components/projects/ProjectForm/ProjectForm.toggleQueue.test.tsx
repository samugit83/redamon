/**
 * The workflow toggles' autosave (PROJ-3, and the write half of P1-3 / plan review R#1):
 *
 * - a saved toggle announces the row its PUT answered (announceProjectWrite), so the header's summary
 *   of the project, which a navigation no longer reads again, takes it; the form reads nothing back.
 *
 * The real form; fetch, the dynamic views (a stub that exposes the workflow's autosave) and the
 * project context are doubles, as in ProjectForm.staleAutoSave.test.tsx.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
// Every dynamic view renders nothing, except the workflow view, which offers two toggles' autosave.
vi.mock('next/dynamic', () => ({
  default: () => (props: { onAutoSaveField?: (field: string, value: unknown) => void }) =>
    props.onAutoSaveField
      ? (
        <>
          <button type="button" onClick={() => props.onAutoSaveField!('nmapEnabled', false)}>nmap-off</button>
          <button type="button" onClick={() => props.onAutoSaveField!('nmapEnabled', true)}>nmap-on</button>
          <button type="button" onClick={() => props.onAutoSaveField!('agentRequireToolConfirmation', false)}>confirmation-off</button>
        </>
      )
      : null,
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
const V2 = '2026-10-12T11:00:00.000Z'
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const h = vi.hoisted(() => ({
  calls: [] as Array<{ url: string; method: string; body?: Record<string, unknown> }>,
}))

beforeEach(() => {
  window.history.replaceState({}, '', '/projects/p1/settings')
  h.calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    h.calls.push({ url, method, body })
    if (url === '/api/projects/p1' && method === 'PUT') {
      return json(200, { id: 'p1', nmapEnabled: true, agentRequireToolConfirmation: true, ...body, updatedAt: V2 })
    }
    if (url === '/api/projects/p1') return json(200, { id: 'p1', updatedAt: V2 })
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
  const initialData = {
    ...MINIMAL_DEFAULTS, id: 'p1', name: 'Lab', targetDomain: 'example.com', nmapEnabled: true,
    agentRequireToolConfirmation: true, updatedAt: V1,
  } as never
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

describe('a saved toggle announces the row it saved', () => {
  test('the header hears the new version with the whole row; the form reads nothing back', async () => {
    const heard: Array<[string, Record<string, unknown> | undefined]> = []
    const off = onProjectWrite('p1', (version, row) => { heard.push([version, row]) })
    draw()
    fireEvent.click(screen.getByText('confirmation-off'))
    await waitFor(() => expect(heard).toHaveLength(1))
    expect(heard[0][0]).toBe(V2)
    expect(heard[0][1]).toMatchObject({ id: 'p1', agentRequireToolConfirmation: false, updatedAt: V2 })
    expect(rowReads()).toEqual([])
    expect(puts()).toHaveLength(1)
    off()
  })
})
