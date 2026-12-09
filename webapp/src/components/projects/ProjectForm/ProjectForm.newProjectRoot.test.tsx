/**
 * A new single-domain project starts with Include Root Domain on, so the name a
 * person types is scanned as well as its subdomains. Only the create form does
 * this: a saved project, and the backend's own default, keep an empty list.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/ProjectForm.newProjectRoot.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'
import { ProjectForm } from './ProjectForm'
import { MINIMAL_DEFAULTS } from './formDefaults'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
vi.mock('next/dynamic', () => ({ default: () => WorkflowProbe }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'actor' }), useOptionalProject: () => ({ userId: 'actor' }) }))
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

function WorkflowProbe({ formData }: { formData: Record<string, unknown> }) {
  return <output data-testid="subdomains">{JSON.stringify(formData.subdomainList)}</output>
}

const json = (value: unknown) => new Response(JSON.stringify(value))

beforeEach(() => {
  window.history.replaceState({}, '', '/')
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/llm-providers')) return json([
      { id: 'chat', providerType: 'openai', name: 'Synthetic chat', apiKey: 'masked', modelIdentifier: 'gpt-4o' },
    ])
    // The backend's default is an empty list (subdomains only); the form's own
    // new-project value must win over it.
    if (url === '/api/projects/defaults') return json({ subdomainList: [], subdomainDiscoveryEnabled: true })
    if (url.endsWith('/settings')) return json({})
    return json([])
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function draw(mode: 'create' | 'edit', initialData?: Record<string, unknown>) {
  render(<QueryClientProvider client={new QueryClient()}><ToastProvider><AlertProvider>
    <ProjectForm mode={mode} initialData={initialData as never}
      onSubmit={vi.fn().mockResolvedValue({}) as never} onCancel={vi.fn()}
      projectIdFromRoute={mode === 'edit' ? 'project-1' : undefined} />
  </AlertProvider></ToastProvider></QueryClientProvider>)
}

const subdomains = () => JSON.parse(screen.getByTestId('subdomains').textContent!)

describe('Include Root Domain on a new project', () => {
  test('a new project starts with the root included, after the backend defaults load', async () => {
    draw('create')
    await waitFor(() => expect(screen.getByTestId('subdomains')).toBeInTheDocument())
    // Wait past the defaults merge: the probe renders before and after it.
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull())
    expect(subdomains()).toEqual(['.'])
  })

  test('a saved project with an empty list keeps it: the default changes nothing saved', async () => {
    draw('edit', { ...MINIMAL_DEFAULTS, id: 'project-1', name: 'Synthetic project',
      targetDomain: 'example.com', subdomainList: [] })
    await waitFor(() => expect(screen.getByTestId('subdomains')).toBeInTheDocument())
    expect(subdomains()).toEqual([])
  })

  test('a copied project keeps the list it was copied with', async () => {
    draw('create', { ...MINIMAL_DEFAULTS, name: 'Synthetic copy',
      targetDomain: 'example.com', subdomainList: ['www.'] })
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull())
    expect(subdomains()).toEqual(['www.'])
  })
})
