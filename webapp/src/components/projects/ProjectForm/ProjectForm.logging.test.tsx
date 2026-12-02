/**
 * The Logging tab of the settings form opened by a Read + Write collaborator (LOGS_MANAGEMENT §8.3,
 * §8.5). The form judges each change against the row as stored, so a retention box that wrote per
 * keystroke read 30 -> 90 as the shortening 9 and refused it. The box is written only when it is
 * left: an editor types 90 and saves it; 7 is refused when the box is left, and the box goes back.
 *
 * The real form and sections; fetch, the scan hooks and the project context are doubles (as in
 * ProjectForm.collaborator.test.tsx).
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/ProjectForm.logging.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'
import type { MyAccess } from '@/lib/authz/projectAccess'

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

import { ProjectForm } from './ProjectForm'
import { MINIMAL_DEFAULTS } from './formDefaults'

const EDITOR: MyAccess = {
  level: 'write', via: 'share', owner: { name: 'Alice', email: 'alice@e2e.local' },
  toggles: { rawData: true, runScans: false, useAgent: false, exploit: false, manage: false },
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  window.history.replaceState({}, '', '/projects/p1/settings')
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async (input: string) =>
    String(input).startsWith('/api/projects/p1/owner-catalog')
      ? json(200, { providers: [], jevProviders: [], attackSkills: [], tradecraftResources: [], mcpServers: [], keys: {}, models: {} })
      : json(200, [])))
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

const onSubmit = vi.fn(async () => ({}))

function drawLoggingTab() {
  onSubmit.mockClear()
  const initialData = {
    ...MINIMAL_DEFAULTS, id: 'p1', userId: 'alice', name: 'ACME lab', targetDomain: 'acme-lab.test',
    updatedAt: '2026-11-13T10:00:00.000Z', attackSkillConfig: { builtIn: {}, user: {} },
    logReconRetentionDays: 30, logTriageRetentionDays: 30, myAccess: EDITOR,
  } as never
  render(
    <ProjectForm mode="edit" initialData={initialData} onSubmit={onSubmit as never} onCancel={vi.fn()} projectIdFromRoute="p1" />,
    { wrapper: providers },
  )
  fireEvent.click(screen.getAllByRole('button').find(b => b.textContent?.trim() === 'Logging')!)
}

const box = (key: string) => document.getElementById(`logging-${key}`) as HTMLInputElement
const refusalShown = (key: string) => screen.queryAllByText(new RegExp(`^${key} needs Manage`)).length > 0

describe('the Logging tab for an editor below Manage', () => {
  test('typing 30 -> 90 key by key is never refused, ends at 90, and the save sends it', async () => {
    drawLoggingTab()
    const input = box('logReconRetentionDays')
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: '9' } })
    fireEvent.change(input, { target: { value: '90' } })
    fireEvent.blur(input)
    expect(input.value).toBe('90')
    expect(refusalShown('logReconRetentionDays')).toBe(false)

    fireEvent.click(screen.getByRole('button', { name: /Update Settings/ }))
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    const sent = (onSubmit.mock.calls[0] as unknown[])[0] as Record<string, unknown>
    expect(sent.logReconRetentionDays).toBe(90)
  })

  test('30 -> 7 is refused when the box is left, not before, and the box goes back to 30', async () => {
    drawLoggingTab()
    const input = box('logTriageRetentionDays')
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: '7' } })
    expect(refusalShown('logTriageRetentionDays')).toBe(false)
    expect(input.value).toBe('7')
    fireEvent.blur(input)
    await waitFor(() => expect(refusalShown('logTriageRetentionDays')).toBe(true))
    expect(input.value).toBe('30')
    expect(screen.getByRole('button', { name: /Update Settings/ })).toBeDisabled()
  })
})
