/**
 * The settings page, its form and ProjectProvider read one project row (P2-2: PROJ-2, PROJ-14):
 *
 * - one request for the row across the provider, the page and the form;
 * - the stale-row repro: a workflow toggle, then /graph and back within 60 s, then another toggle:
 *   the form opens on the row the first toggle saved, so the second is not refused (no 409);
 * - a newer row (MCP wrote it) is rebased onto in place: with no unsaved edits the form takes it and
 *   stays clean; an edited field is kept and the others are taken; an edited field the server changed
 *   too is kept, warned about once, and the next save keeps its old version, so the PUT refuses it.
 *
 * The real page, form, provider and query layer; fetch (a server that does the PUT's compare-and-swap
 * on `updatedAt`), the session, the dynamic views (a stub that toggles as WorkflowView does and edits
 * one field) and the scan hooks are doubles.
 *
 * Run: npx vitest run --no-file-parallelism "src/app/projects/[id]/settings/page.projectRow.test.tsx"
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor, act } from '@testing-library/react'
import { AlertProvider, ToastProvider } from '@/components/ui'

type Field = (field: string, value: unknown) => void
const nav = vi.hoisted(() => ({
  pathname: '/projects/p1/settings',
  search: new URLSearchParams(''),
  router: { push: () => {}, back: () => {}, replace: () => {}, refresh: () => {} },
  auth: { user: { id: 'me' }, isLoading: false, refresh: async () => {} },
}))
vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'p1' }),
  useRouter: () => nav.router,
  useSearchParams: () => nav.search,
  usePathname: () => nav.pathname,
}))
vi.mock('@/providers/AuthProvider', () => ({ useAuth: () => nav.auth, useOptionalAuth: () => nav.auth }))
vi.mock('@/hooks/useCan', () => ({ useCan: () => false, useRbacFlags: () => null }))
// Every dynamic view renders nothing, except the workflow view: it toggles (updateField, then the
// autosave, as WorkflowView's handleToggle does), edits one field without saving, and shows two.
vi.mock('next/dynamic', () => ({
  default: () => (props: { onAutoSaveField?: Field; updateField?: Field; formData?: Record<string, unknown> }) => {
    if (!props.onAutoSaveField) return null
    const toggle = (field: string, value: boolean) => () => {
      props.updateField!(field, value)
      props.onAutoSaveField!(field, value)
    }
    return (
      <>
        <span data-testid="nmap">{String(props.formData?.nmapEnabled)}</span>
        <span data-testid="rate">{String(props.formData?.naabuRateLimit)}</span>
        <button type="button" onClick={toggle('nmapEnabled', false)}>nmap-off</button>
        <button type="button" onClick={toggle('nmapEnabled', true)}>nmap-on</button>
        <button type="button" onClick={() => props.updateField!('naabuRateLimit', 50)}>edit-rate</button>
        <button type="button" onClick={() => props.updateField!('nmapEnabled', false)}>edit-nmap</button>
      </>
    )
  },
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
vi.mock('./page.module.css', () => ({ default: new Proxy({}, { get: (_t, k) => String(k) }) }))
// The form's sections without their chunks: the Agent Skills tab reads at once.
vi.mock('@/components/projects/ProjectForm/formSections', async () =>
  (await import('@/components/projects/ProjectForm/formSections.testUtils')).eagerFormSections())
// The Agent Skills tab (`?tab=attack`), reduced to the toggles and one other setting.
vi.mock('@/components/projects/ProjectForm/sections/AttackSkillsSection', () => ({
  AttackSkillsSection: ({ data, updateField }: { data: Record<string, unknown>; updateField: Field }) => (
    <div>
      <pre data-testid="cfg">{JSON.stringify(data.attackSkillConfig)}</pre>
      <span data-testid="skills-rate">{String(data.naabuRateLimit)}</span>
      <button type="button" onClick={() => updateField('attackSkillConfig', { builtIn: { xss: true }, user: { sk1: false } })}>skills-toggle</button>
      <button type="button" onClick={() => updateField('naabuRateLimit', 50)}>skills-edit-rate</button>
    </div>
  ),
}))

import ProjectSettingsPage from './page'
import { ProjectProvider } from '@/providers/ProjectProvider'
import { QueryProvider } from '@/providers/QueryProvider'
import { MINIMAL_DEFAULTS } from '@/components/projects/ProjectForm/formDefaults'
import { CHANGED_WHILE_EDITING } from '@/components/projects/ProjectForm/ProjectForm'
import { markProjectsStale } from '@/lib/projectStale'
import { postUserSkillsChanged } from '@/lib/userSkillsChannel'
import { useProject } from '@/providers/ProjectProvider'
import { useProjectFieldSave } from '@/hooks/useProjectFieldSave'

const V1 = '2026-10-12T10:00:00.000Z'
const V2 = '2026-10-12T11:00:00.000Z'
const later = (version: string) => new Date(Date.parse(version) + 60_000).toISOString()
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const STALE_NOTICE = /Someone else changed this project/

const h = vi.hoisted(() => ({
  calls: [] as Array<{ url: string; method: string; body?: Record<string, unknown> }>,
  /** The project row as the server holds it. */
  row: {} as Record<string, unknown>,
  /** When set, a GET of the row is answered as the row stands when it is asked, once this resolves. */
  gate: null as Promise<void> | null,
}))

beforeEach(() => {
  window.history.replaceState({}, '', '/projects/p1/settings')
  localStorage.clear()
  // Opened from the projects page: the card's pick saved the project.
  localStorage.setItem('redamon-current-project', 'p1')
  h.calls = []
  h.gate = null
  h.row = {
    ...MINIMAL_DEFAULTS, id: 'p1', userId: 'me', name: 'Lab', targetDomain: 'example.com',
    nmapEnabled: true, naabuRateLimit: 10, stealthMode: false, agentRequireToolConfirmation: true,
    createdAt: V1, updatedAt: V1,
  }
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) : undefined
    h.calls.push({ url, method, body })
    if (url === '/api/projects/p1' && method === 'PUT') {
      if (body.updatedAt !== h.row.updatedAt) return json(409, { error: 'This project changed since you opened it.', code: 'stale_save' })
      h.row = { ...h.row, ...body, updatedAt: later(String(h.row.updatedAt)) }
      return json(200, h.row)
    }
    if (url === '/api/projects/p1') {
      const answer = { ...h.row }
      if (h.gate) await h.gate
      return json(200, answer)
    }
    if (url.includes('/settings')) return json(200, {})
    return json(200, [])
  }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState({}, '', '/')
  localStorage.clear()
})

/** The layout's providers around the settings page; `open: false` is another page (/graph), `other`. */
function tree(open: boolean, other: React.ReactNode = null) {
  return (
    <QueryProvider>
      <ProjectProvider>
        <ToastProvider>
          <AlertProvider>
            {open ? <ProjectSettingsPage /> : other}
          </AlertProvider>
        </ToastProvider>
      </ProjectProvider>
    </QueryProvider>
  )
}

/** The /graph header's stealth switch, wired as app/graph/page.tsx wires it. */
function StealthSwitch() {
  const { projectId, currentProject, setCurrentProject } = useProject()
  const save = useProjectFieldSave(projectId, currentProject, setCurrentProject)
  return (
    <button type="button" disabled={!currentProject} onClick={() => void save('stealthMode', !currentProject?.stealthMode, 'Could not change Stealth Mode')}>
      stealth
    </button>
  )
}

const rowReads = () => h.calls.filter(c => c.method === 'GET' && c.url === '/api/projects/p1')
const puts = () => h.calls.filter(c => c.method === 'PUT' && c.url === '/api/projects/p1')
const settle = () => act(async () => { await new Promise(r => setTimeout(r, 20)) })
const updateButton = () => screen.getByRole('button', { name: /Update Settings/ })

async function open() {
  const view = render(tree(true))
  await waitFor(() => expect(screen.getByTestId('nmap')).toHaveTextContent('true'))
  await settle()
  return view
}

/** Leave for /graph, and come back, within the 60 s the row stays fresh. */
async function leave(rerender: (ui: React.ReactElement) => void) {
  nav.pathname = '/graph'
  rerender(tree(false))
  await settle()
}
function comeBack(rerender: (ui: React.ReactElement) => void) {
  nav.pathname = '/projects/p1/settings'
  rerender(tree(true))
}

/** The next GET of the row waits until the returned function is called. */
function holdReads(): () => Promise<void> {
  let release!: () => void
  h.gate = new Promise<void>((r) => { release = r })
  return async () => {
    h.gate = null
    await act(async () => { release(); await new Promise(r => setTimeout(r, 20)) })
  }
}

describe('one row for the provider, the page and the form', () => {
  test('opening the settings reads the row once', async () => {
    await open()
    expect(rowReads()).toHaveLength(1)
  })
})

describe('the stale-row repro (PROJ-2)', () => {
  test('a toggle, /graph and back, another toggle: the second carries the first one\'s version, no 409', async () => {
    const { rerender } = await open()
    fireEvent.click(screen.getByText('nmap-off'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    expect(puts()[0].body).toEqual({ nmapEnabled: false, updatedAt: V1 })
    const saved = later(V1)
    await waitFor(() => expect(h.row.updatedAt).toBe(saved))
    await settle()

    await leave(rerender)
    // The page reads the row again on mount, slowly: the form must not wait for it.
    const deliver = holdReads()
    comeBack(rerender)
    await waitFor(() => expect(screen.getByTestId('nmap')).toHaveTextContent('false'))

    fireEvent.click(screen.getByText('nmap-on'))
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1].body).toEqual({ nmapEnabled: true, updatedAt: saved })
    await waitFor(() => expect(h.row.nmapEnabled).toBe(true))
    await deliver()
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
    expect(screen.getByTestId('nmap')).toHaveTextContent('true')
  })
})

describe('a newer row is rebased onto in place', () => {
  test('no unsaved edits: the form takes it, stays clean, and saves with its version', async () => {
    const { rerender } = await open()
    await leave(rerender)
    // An MCP agent writes the row while the person is on /graph.
    h.row = { ...h.row, nmapEnabled: false, naabuRateLimit: 99, updatedAt: V2 }
    comeBack(rerender)
    // At once the cached row; then the server's, which the page read again.
    expect(screen.getByTestId('nmap')).toHaveTextContent('true')
    await waitFor(() => expect(screen.getByTestId('nmap')).toHaveTextContent('false'))
    expect(screen.getByTestId('rate')).toHaveTextContent('99')
    expect(updateButton()).toBeDisabled()
    expect(screen.queryByText(CHANGED_WHILE_EDITING)).toBeNull()

    fireEvent.click(screen.getByText('nmap-on'))
    await waitFor(() => expect(puts()).toHaveLength(1))
    expect(puts()[0].body).toEqual({ nmapEnabled: true, updatedAt: V2 })
    await waitFor(() => expect(h.row.nmapEnabled).toBe(true))
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
  })

  test('an unsaved edit is kept, the other fields are taken, and the save carries the new version', async () => {
    await open()
    fireEvent.click(screen.getByText('edit-rate'))
    await waitFor(() => expect(updateButton()).toBeEnabled())

    h.row = { ...h.row, nmapEnabled: false, updatedAt: V2 }
    act(() => markProjectsStale('p1'))
    await waitFor(() => expect(screen.getByTestId('nmap')).toHaveTextContent('false'))
    expect(screen.getByTestId('rate')).toHaveTextContent('50')
    expect(updateButton()).toBeEnabled()
    expect(screen.queryByText(CHANGED_WHILE_EDITING)).toBeNull()

    fireEvent.click(updateButton())
    await waitFor(() => expect(puts()).toHaveLength(1))
    expect(puts()[0].body).toMatchObject({ naabuRateLimit: 50, nmapEnabled: false, updatedAt: V2 })
    await waitFor(() => expect(h.row.naabuRateLimit).toBe(50))
  })

  test('an edited field the server changed too: the edit is kept, one warning, and the save is refused as stale', async () => {
    await open()
    fireEvent.click(screen.getByText('edit-rate'))
    await waitFor(() => expect(updateButton()).toBeEnabled())

    h.row = { ...h.row, naabuRateLimit: 99, nmapEnabled: false, updatedAt: V2 }
    act(() => markProjectsStale('p1'))
    expect(await screen.findAllByText(CHANGED_WHILE_EDITING)).toHaveLength(1)
    expect(screen.getByTestId('rate')).toHaveTextContent('50')
    expect(screen.getByTestId('nmap')).toHaveTextContent('false')

    fireEvent.click(updateButton())
    await waitFor(() => expect(puts()).toHaveLength(1))
    expect(puts()[0].body).toMatchObject({ naabuRateLimit: 50, updatedAt: V1 })
    await settle()
    expect(h.row).toMatchObject({ naabuRateLimit: 99, updatedAt: V2 })
    expect(screen.getAllByText(CHANGED_WHILE_EDITING)).toHaveLength(1)
  })
})

describe('a header save refused as stale leaves no mixed row (W2 review, finding 1)', () => {
  test('an MCP write, then the /graph stealth switch: the settings form opened within 60 s holds the MCP value, and its save keeps it', async () => {
    nav.pathname = '/graph'
    const { rerender } = render(tree(false, <StealthSwitch />))
    await waitFor(() => expect(screen.getByText('stealth')).toBeEnabled())
    await settle()
    expect(rowReads()).toHaveLength(1)

    // An MCP agent writes a scan setting; the header still holds V1.
    h.row = { ...h.row, naabuRateLimit: 99, updatedAt: V2 }
    fireEvent.click(screen.getByText('stealth'))
    expect(await screen.findByText(STALE_NOTICE)).toBeInTheDocument()
    await settle()
    expect(puts()).toHaveLength(1)

    // To the settings page, well within the 60 s the row stays fresh.
    comeBack(rerender)
    await waitFor(() => expect(screen.getByTestId('rate')).toHaveTextContent('99'))
    await settle()
    expect(screen.getByTestId('rate')).toHaveTextContent('99')

    // A full save of another setting carries the MCP value, not the one from before it.
    fireEvent.click(screen.getByText('edit-nmap'))
    await waitFor(() => expect(updateButton()).toBeEnabled())
    fireEvent.click(updateButton())
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1].body).toMatchObject({ nmapEnabled: false, naabuRateLimit: 99, updatedAt: V2 })
    await waitFor(() => expect(h.row.nmapEnabled).toBe(false))
    expect(h.row.naabuRateLimit).toBe(99)
  })
})

describe('the form\'s own skills event after a save (W2 review, finding 2)', () => {
  const WARNINGS = /changed in another window|changed by a save elsewhere/
  const cfg = () => JSON.parse(screen.getByTestId('cfg').textContent!)

  test('toggles and another setting saved, then its own skills event and a drawer toggle elsewhere: no warning, the toggle is taken', async () => {
    window.history.replaceState({}, '', '/projects/p1/settings?tab=attack')
    h.row = { ...h.row, attackSkillConfig: { builtIn: { xss: true }, user: { sk1: true } } }
    render(tree(true))
    await waitFor(() => expect(screen.getByTestId('skills-rate')).toHaveTextContent('10'))
    await settle()

    fireEvent.click(screen.getByText('skills-toggle'))
    fireEvent.click(screen.getByText('skills-edit-rate'))
    await waitFor(() => expect(updateButton()).toBeEnabled())
    // Every read of the row after the save answers slowly: the page renders whatever the cache
    // holds meanwhile before the form's own skills event reads the row.
    const deliver = holdReads()
    fireEvent.click(updateButton())
    await waitFor(() => expect(puts()).toHaveLength(1))
    const saved = later(V1)
    await waitFor(() => expect(h.row.updatedAt).toBe(saved))
    await settle()
    await deliver()
    await settle()
    expect(screen.queryByText(WARNINGS)).toBeNull()

    // The chat drawer, in another window, turns a skill on: the row moves on with only the toggles.
    const drawerCfg = { builtIn: { xss: true }, user: { sk1: false, sk2: true } }
    h.row = { ...h.row, attackSkillConfig: drawerCfg, updatedAt: later(saved) }
    act(() => postUserSkillsChanged({ projectId: 'p1' }))
    await waitFor(() => expect(cfg()).toEqual(drawerCfg))
    await settle()
    expect(screen.queryByText(WARNINGS)).toBeNull()
    expect(updateButton()).toBeDisabled()

    // Its next save carries the drawer's version: not refused as stale.
    fireEvent.click(screen.getByText('skills-toggle'))
    await waitFor(() => expect(updateButton()).toBeEnabled())
    fireEvent.click(updateButton())
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1].body).toMatchObject({ naabuRateLimit: 50, updatedAt: later(saved) })
    await waitFor(() => expect(h.row.updatedAt).toBe(later(later(saved))))
    expect(screen.queryByText(STALE_NOTICE)).toBeNull()
  })
})
