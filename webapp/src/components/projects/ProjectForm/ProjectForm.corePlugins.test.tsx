/**
 * A Core plugin's settings section in the project form. The real form; fetch, the scan hooks and
 * the project context are doubles (as in ProjectForm.collaborator.test.tsx).
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
// The sections without their chunks: a tab reads at once (formSections.testUtils).
vi.mock('./formSections', async () => (await import('./formSections.testUtils')).eagerFormSections())
vi.mock('next/dynamic', () => ({ default: () => () => null }))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'bob' }),
  useOptionalProject: () => ({ userId: 'bob' }),
}))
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
vi.mock('@/components/plugins/skills/PluginSkillRow', () => ({ PluginSkillRow: () => null }))
vi.mock('@/components/plugins/skills/usePluginSkillOverrides', () => ({
  usePluginSkillOverrides: () => ({ bySkill: new Map(), rowActions: {}, reload: vi.fn(), error: null }),
}))

vi.mock('@/components/coreSlots/CoreSlot', () => ({
  CoreSlotScreen: ({ id, projectId }: { id: string; projectId: string }) => <p>screen {id} of {projectId}</p>,
}))
vi.mock('@/lib/corePlugins/index.generated', async () => ({
  CORE_PLUGINS: [{ id: 'example-core-plugin', version: '1.0.0', displayName: 'Example Core plugin' }],
  CORE_PLUGIN_ENTRIES: [{ id: 'example-core-plugin', register: (await import('@core-plugin-example/index')).default }],
}))

import { ProjectForm } from './ProjectForm'
import { MINIMAL_DEFAULTS } from './formDefaults'

const SECTION = 'example-core-plugin:example-section'
const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async () => json([])))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function form(mode: 'create' | 'edit', search = '') {
  window.history.replaceState({}, '', `/projects/p1/settings${search}`)
  const providers = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={new QueryClient()}>
      <ToastProvider><AlertProvider>{children}</AlertProvider></ToastProvider>
    </QueryClientProvider>
  )
  const saved = { id: 'p1', userId: 'bob', name: 'ACME lab', targetDomain: 'acme-lab.test', updatedAt: '2026-11-13T10:00:00.000Z' }
  render(
    <ProjectForm mode={mode} onSubmit={vi.fn() as never} onCancel={vi.fn()} projectIdFromRoute={mode === 'edit' ? 'p1' : undefined}
      initialData={{ ...MINIMAL_DEFAULTS, ...(mode === 'edit' ? saved : {}), attackSkillConfig: { builtIn: {}, user: {} } } as never} />,
    { wrapper: providers },
  )
}

describe('a Core plugin’s section of the project settings', () => {
  test('is a tab of a saved project, in a group of its own', () => {
    form('edit')
    expect(screen.queryByText(`screen ${SECTION} of p1`)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Example section' }))
    expect(screen.getByText(`screen ${SECTION} of p1`)).toBeInTheDocument()
  })

  test('opens from its link', () => {
    form('edit', `?tab=${SECTION}`)
    expect(screen.getByText(`screen ${SECTION} of p1`)).toBeInTheDocument()
  })

  test('waits for the project to exist', () => {
    form('create')
    expect(screen.queryByRole('button', { name: 'Example section' })).toBeNull()
  })
})
