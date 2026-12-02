/**
 * The built-in preset picker is a chunk of its own (P5-2): the form renders without it, the
 * Recon Preset tab fetches it on its first open, and a chunk that does not load says so inside the
 * picker's modal with a Retry that loads it, instead of replacing the settings page.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/ProjectForm.presetPicker.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'

const h = vi.hoisted(() => ({ chunkFails: false, loads: 0 }))

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
// The retries of a failed chunk, without their wait: they fail too when the chunk is gone.
vi.mock('@/app/graph/components/AIAssistantDrawer/lazyChunk', () => ({
  retryImport: (load: () => Promise<unknown>) => (h.chunkFails ? Promise.reject(new Error('Loading chunk 7 failed')) : load()),
}))
vi.mock('./WorkflowView/WorkflowView', () => ({ WorkflowView: () => null }))
vi.mock('./ReconPresetModal', () => {
  h.loads += 1
  return { ReconPresetModal: ({ isOpen }: { isOpen: boolean }) => (isOpen ? <div role="dialog">built-in presets</div> : null) }
})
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

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async (url: string) => (url.includes('/settings') ? json(200, {}) : json(200, []))))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function providers({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <ToastProvider><AlertProvider>{children}</AlertProvider></ToastProvider>
    </QueryClientProvider>
  )
}

const presetTab = () => screen.getAllByRole('button').find(b => b.textContent?.trim() === 'Recon Preset')!

describe('the recon preset picker chunk', () => {
  test('is not loaded with the form; a failed load shows Retry in its modal, and Retry opens it', async () => {
    h.chunkFails = true
    const initialData = { ...MINIMAL_DEFAULTS, id: 'p1', userId: 'alice', name: 'Lab', targetDomain: 'example.com', reconPresetId: 'stealth-recon' } as never
    render(
      <ProjectForm mode="edit" initialData={initialData} onSubmit={vi.fn() as never} onCancel={vi.fn()} projectIdFromRoute="p1" />,
      { wrapper: providers },
    )
    expect(h.loads).toBe(0)

    fireEvent.click(presetTab())
    const retry = await screen.findByRole('button', { name: 'Retry' })
    expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t load the recon presets.')
    expect(screen.getByRole('heading', { name: 'Recon Presets' })).toBeInTheDocument()
    expect(screen.queryByText('built-in presets')).toBeNull()

    h.chunkFails = false
    fireEvent.click(retry)
    expect(await screen.findByText('built-in presets')).toBeInTheDocument()
    expect(h.loads).toBe(1)
  })
})
