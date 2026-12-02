/**
 * Typing in the settings form (PROJ-9, PROJ-10): a keystroke renders the section it is typed in,
 * not the other sections of its tab, and in the workflow view not the diagram nor any of its tool
 * nodes. The save is unchanged: Update Settings still sends every field of the project, the one
 * edited with its new value.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/ProjectForm.typing.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'

const h = vi.hoisted(() => ({
  renders: { naabu: 0, nmap: 0, canvas: 0, toolNodes: 0 },
}))

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
// The sections without their chunks: a tab reads at once (formSections.testUtils).
vi.mock('./formSections', async () => (await import('./formSections.testUtils')).eagerFormSections())
// The diagram without React Flow: each node through its node type, so a node's renders are counted.
vi.mock('@xyflow/react', async () => {
  const { createElement } = await import('react')
  type FlowNode = { id: string; type: string; data: unknown }
  return {
    ReactFlow: ({ nodes, nodeTypes, children }: { nodes: FlowNode[]; nodeTypes: Record<string, React.ComponentType<{ id: string; data: unknown }>>; children?: ReactNode }) => {
      h.renders.canvas += 1
      return createElement('div', null, ...nodes.map(n => createElement(nodeTypes[n.type], { key: n.id, id: n.id, data: n.data })), children)
    },
    Controls: () => null,
    MiniMap: () => null,
    Handle: () => null,
    Position: { Left: 'left', Right: 'right', Top: 'top', Bottom: 'bottom' },
    getSmoothStepPath: () => ['', 0, 0],
  }
})
vi.mock('./WorkflowView/ToolNode', async () => {
  const { memo, createElement } = await import('react')
  return {
    ToolNode: memo(({ data }: { data: { toolId: string; enabled: boolean; enabledField: string; onOpenSettings: (id: string) => void; onToggle: (field: string, value: boolean) => void } }) => {
      h.renders.toolNodes += 1
      return createElement('span', null,
        createElement('button', { type: 'button', onClick: () => data.onOpenSettings(data.toolId) }, `settings ${data.toolId}`),
        createElement('button', { type: 'button', onClick: () => data.onToggle(data.enabledField, !data.enabled) }, `${data.toolId} ${data.enabled ? 'on' : 'off'}`))
    }),
  }
})
vi.mock('./WorkflowView/DataNode', () => ({ DataNode: () => null }))
vi.mock('@/hooks/useTheme', () => ({ useTheme: () => ({ resolvedTheme: 'dark' }) }))
vi.mock('./WorkflowView/InputNode', () => ({ InputNode: () => null }))
vi.mock('./WorkflowView/useToolNodeCounts', () => {
  const counts = new Map()
  return { useDataNodeCounts: () => ({ dataNodeCounts: counts, isLoading: false }) }
})
vi.mock('./sections/NaabuSection', async orig => {
  const m = await orig<typeof import('./sections/NaabuSection')>()
  const { createElement } = await import('react')
  return { NaabuSection: (props: Parameters<typeof m.NaabuSection>[0]) => { h.renders.naabu += 1; return createElement(m.NaabuSection, props) } }
})
vi.mock('./sections/NmapSection', async orig => {
  const m = await orig<typeof import('./sections/NmapSection')>()
  const { createElement } = await import('react')
  return { NmapSection: (props: Parameters<typeof m.NmapSection>[0]) => { h.renders.nmap += 1; return createElement(m.NmapSection, props) } }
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
import { fieldsWhere } from '@/lib/reconSettings/registrySlim'

const UPDATED_AT = '2026-11-30T10:00:00.000Z'

/** A whole project row: every column at its default, a name and a target. */
function fixtureRow(): Record<string, unknown> {
  const row: Record<string, unknown> = {}
  for (const f of fieldsWhere(() => true)) row[f.key] = f.has_default ? f.default : null
  return {
    ...row,
    id: 'p1', userId: 'alice', name: 'Lab', targetDomain: 'example.com',
    naabuEnabled: true, nmapEnabled: true, naabuRateLimit: 1234,
    createdAt: UPDATED_AT, updatedAt: UPDATED_AT,
  }
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })

beforeEach(() => {
  h.renders = { naabu: 0, nmap: 0, canvas: 0, toolNodes: 0 }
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

function draw(row: Record<string, unknown>) {
  const onSubmit = vi.fn(async (data: Record<string, unknown>) => ({ ...data, updatedAt: '2026-11-30T10:00:01.000Z' }))
  render(
    <ProjectForm mode="edit" initialData={row as never} onSubmit={onSubmit as never} onSaveAndStay={onSubmit as never}
      onCancel={vi.fn()} projectIdFromRoute="p1" />,
    { wrapper: providers },
  )
  return onSubmit
}

const tabButton = (label: string) => screen.getAllByRole('button').find(b => b.textContent?.trim() === label)!
const reset = () => { h.renders = { naabu: 0, nmap: 0, canvas: 0, toolNodes: 0 } }

/** What Update Settings sends for `row` with `edits`: every field the form holds (P5-2: unchanged). */
function expectedBody(row: Record<string, unknown>, edits: Record<string, unknown>) {
  // roeEnabled is derived, never held by the form nor sent.
  const rest = { ...row }
  delete rest.roeEnabled
  return {
    ...MINIMAL_DEFAULTS, ...rest, jevProviderId: row.jevProviderId ?? null,
    ...edits,
    reconPresetId: row.reconPresetId ?? null, updatedAt: UPDATED_AT,
  }
}

describe('a keystroke in the settings form', () => {
  test('tab view: renders its own section, not the next one on the tab; the save sends every field', async () => {
    const row = fixtureRow()
    const onSubmit = draw(row)
    fireEvent.click(screen.getByTitle('Tab view'))
    fireEvent.click(tabButton('Port Scanning'))
    const rate = screen.getByDisplayValue('1234')
    reset()

    fireEvent.change(rate, { target: { value: '1500' } })
    expect(screen.getByDisplayValue('1500')).toBeInTheDocument()
    expect(h.renders.naabu).toBeGreaterThan(0)
    expect(h.renders.nmap).toBe(0)

    fireEvent.click(screen.getByRole('button', { name: /Update Settings/ }))
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    const body = onSubmit.mock.calls[0][0]
    expect(Object.keys(body).sort()).toEqual(Object.keys(expectedBody(row, {})).sort())
    expect(body).toEqual(expectedBody(row, { naabuRateLimit: 1500 }))
  })

  test('workflow view: renders the dialog section, not the diagram nor any tool node', async () => {
    const row = fixtureRow()
    const onSubmit = draw(row)
    fireEvent.click(await screen.findByRole('button', { name: 'settings Naabu' }))
    const rate = await screen.findByDisplayValue('1234')
    expect(h.renders.canvas).toBeGreaterThan(0)
    expect(h.renders.toolNodes).toBeGreaterThan(30)
    reset()

    fireEvent.change(rate, { target: { value: '1500' } })
    fireEvent.change(screen.getByDisplayValue('1500'), { target: { value: '1600' } })
    expect(h.renders.naabu).toBeGreaterThan(0)
    expect(h.renders.canvas).toBe(0)
    expect(h.renders.toolNodes).toBe(0)

    // The dialog's own Update Settings saves the whole form, as before.
    fireEvent.click(screen.getAllByRole('button', { name: /Update Settings/ }).at(-1)!)
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    expect(onSubmit.mock.calls[0][0]).toEqual(expectedBody(row, { naabuRateLimit: 1600 }))
  })

  test('a tool switched in the diagram is drawn: the diagram follows each tool state', async () => {
    draw(fixtureRow())
    const nmap = await screen.findByRole('button', { name: 'Nmap on' })
    reset()
    fireEvent.click(nmap)
    expect(await screen.findByRole('button', { name: 'Nmap off' })).toBeInTheDocument()
    expect(h.renders.canvas).toBeGreaterThan(0)
  })
})
