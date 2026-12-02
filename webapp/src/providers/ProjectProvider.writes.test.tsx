/**
 * ProjectProvider reads the open project once, not on every navigation (P1-3 as corrected by the plan
 * review's R#1 and R#18):
 *
 * - a navigation that keeps the project reads nothing; one that names another project reads that one;
 * - a write of the held project announced in this tab (announceProjectWrite) patches the summary from
 *   the row the writer answered with, or reads the row again when the writer has none; an older or
 *   equal version changes nothing; a re-read that got no answer is made at the next navigation;
 * - R#1: an autosave of agentRequireToolConfirmation, then a navigation to /graph: the drawer header
 *   shows the new value (the "Auto-exec" badge);
 * - a list row picked on a page whose URL names no project is read whole at once;
 * - URL-only syncs go through window.history.replaceState, never router.replace (a server navigation);
 * - the context value stays the same object across a navigation that changes none of it (SHELL-8).
 *
 * Run: npx vitest run --no-file-parallelism src/providers/ProjectProvider.writes.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act, waitFor } from '@testing-library/react'
import React from 'react'
import { ConnectionStatus } from '@/lib/websocket-types'

const nav = vi.hoisted(() => ({
  search: '',
  memo: null as { str: string; params: URLSearchParams } | null,
  pathname: '/graph',
  router: { replace: vi.fn(), push: vi.fn(), refresh: vi.fn() },
  // One object across renders, as AuthProvider's state is.
  auth: { user: { id: 'me' }, isLoading: false, refresh: async () => {} },
}))
vi.mock('@/hooks/useCan', () => ({ useCan: () => false, useRbacFlags: () => null }))
vi.mock('@/providers/AuthProvider', () => ({ useAuth: () => nav.auth }))
vi.mock('@/hooks/useTheme', () => ({ useTheme: () => ({ isLight: false }) }))
// One object per navigation, as Next's own hook gives it: a new one at each URL, the same across renders.
vi.mock('next/navigation', () => ({
  useSearchParams: () => {
    const url = `${nav.pathname}?${nav.search}`
    if (nav.memo?.str !== url) nav.memo = { str: url, params: new URLSearchParams(nav.search) }
    return nav.memo.params
  },
  useRouter: () => nav.router,
  usePathname: () => nav.pathname,
}))

import { ProjectProvider, useProject } from './ProjectProvider'
import { announceProjectWrite } from '@/lib/projectVersion'
import { DrawerHeader } from '@/app/graph/components/AIAssistantDrawer/DrawerHeader'

const V1 = '2026-11-01T10:00:00.000Z'
const V2 = '2026-11-01T11:00:00.000Z'
/** The whole row as GET /api/projects/[id] and a PUT answer carry it (the summary's columns). */
const row = (id: string, version: string, extra: Record<string, unknown> = {}) => ({
  id, name: `Project ${id}`, targetDomain: 'example.com', stealthMode: false, agentRequireToolConfirmation: true,
  roeGlobalMaxRps: 0, roeExcludedHosts: [], roeTimeWindowEnabled: false, agentOpenaiModel: 'model-a',
  createdAt: V1, updatedAt: version, ...extra,
})

/** What GET /api/projects/<id> answers now, per id; 'throw' is no answer. */
let rows: Record<string, Record<string, unknown> | 'throw'>
let reads: string[]
/**
 * A read of the id named here is answered as the row stood when it was asked, but delivered only when
 * the test opens the gate: a slow answer that lands after what happened meanwhile.
 */
let gates: Record<string, Promise<void> | undefined>
function gate(id: string): () => void {
  let open!: () => void
  gates[id] = new Promise<void>((r) => { open = r })
  return () => { delete gates[id]; open() }
}

beforeEach(() => {
  localStorage.clear()
  nav.search = ''
  nav.memo = null
  nav.pathname = '/graph'
  nav.router.replace.mockClear()
  nav.router.refresh.mockClear()
  window.history.replaceState(null, '', '/graph')
  rows = { P1: row('P1', V1), P2: row('P2', V1) }
  reads = []
  gates = {}
  vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: RequestInit) => {
    const u = String(url)
    const method = init?.method ?? 'GET'
    const m = /^\/api\/projects\/([^/?]+)$/.exec(u)
    if (m && method === 'GET') {
      reads.push(m[1])
      const answer = rows[m[1]]
      if (gates[m[1]]) await gates[m[1]]
      if (answer === 'throw') throw new TypeError('Failed to fetch')
      if (!answer) return new Response(JSON.stringify({ error: 'Project not found' }), { status: 404 })
      return new Response(JSON.stringify(answer), { status: 200 })
    }
    return new Response('{}', { status: 200 })
  }))
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  window.history.replaceState(null, '', '/')
})

let api: ReturnType<typeof useProject> | null = null
const values: Array<ReturnType<typeof useProject>> = []
/** The graph page's drawer header, fed by the provider as app/graph/page.tsx feeds it. */
function GraphProbe() {
  const project = useProject()
  React.useEffect(() => { api = project })
  values.push(project)
  return (
    <div>
      <span data-testid="project">{project.currentProject?.id ?? 'none'}</span>
      <span data-testid="version">{project.currentProject?.updatedAt ?? ''}</span>
      <span data-testid="stealth">{String(project.currentProject?.stealthMode)}</span>
      <DrawerHeader
        status={ConnectionStatus.CONNECTED} reconnectAttempt={0} sessionId="session-12345678"
        requireToolConfirmation={project.currentProject?.agentRequireToolConfirmation ?? true}
        hasOtherChains={false} isOtherChainsHidden={false} showHistory={false} setShowHistory={() => {}}
        handleNewChat={() => {}} handleDownloadMarkdown={() => {}} chatItems={[]} onClose={() => {}}
        conversations={[]} handleSelectConversation={() => {}} handleDeleteConversation={() => {}}
        handleHistoryNewChat={() => {}}
      />
    </div>
  )
}
// One element for every render, so only a change of the context re-renders it.
const probe = <GraphProbe />

function mount() {
  values.length = 0
  return render(<ProjectProvider>{probe}</ProjectProvider>)
}
/** A client navigation: the URL changes and the provider re-renders with Next's new searchParams. */
function navigate(rerender: (ui: React.ReactElement) => void, pathname: string, search = '') {
  nav.pathname = pathname
  nav.search = search
  window.history.replaceState(null, '', `${pathname}${search ? `?${search}` : ''}`)
  act(() => rerender(<ProjectProvider>{probe}</ProjectProvider>))
}
const settle = () => act(async () => { await new Promise(r => setTimeout(r, 0)) })

describe('a navigation reads the project only when it must', () => {
  test('navigations that keep the project read nothing, and hand the same context value', async () => {
    nav.search = 'project=P1'
    const { rerender } = mount()
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P1'))
    expect(reads).toEqual(['P1'])
    const before = values.length
    const value = api

    navigate(rerender, '/insights', 'project=P1&tab=findings')
    navigate(rerender, '/reports')
    navigate(rerender, '/graph', 'project=P1')
    await settle()
    expect(reads).toEqual(['P1'])
    expect(values.length).toBe(before)
    expect(api).toBe(value)
  })

  test('a navigation that names another project reads that one', async () => {
    nav.search = 'project=P1'
    const { rerender } = mount()
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P1'))
    navigate(rerender, '/graph', 'project=P2')
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P2'))
    expect(reads).toEqual(['P1', 'P2'])
  })
})

describe('a write announced in this tab reaches the summary', () => {
  test('R#1: an autosave of tool confirmation, then /graph: the drawer header shows it, with no read', async () => {
    nav.pathname = '/projects/P1/settings'
    localStorage.setItem('redamon-current-project', 'P1')
    const { rerender } = mount()
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V1))
    expect(screen.queryByText('Auto-exec')).toBeNull()

    // The settings form's autosave answers the row and announces it (ProjectForm.toggleQueue.test.tsx).
    act(() => announceProjectWrite('P1', V2, row('P1', V2, { agentRequireToolConfirmation: false })))
    navigate(rerender, '/graph', 'project=P1')
    await settle()

    expect(screen.getByText('Auto-exec')).toBeInTheDocument()
    expect(screen.getByTestId('version')).toHaveTextContent(V2)
    expect(reads).toEqual(['P1'])
  })

  test('a write announced without its row (an upload) reads the row again, once', async () => {
    nav.search = 'project=P1'
    mount()
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V1))
    rows.P1 = row('P1', V2, { stealthMode: true, agentRequireToolConfirmation: false })
    act(() => announceProjectWrite('P1', V2))
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V2))
    expect(screen.getByTestId('stealth')).toHaveTextContent('true')
    expect(screen.getByText('Auto-exec')).toBeInTheDocument()
    expect(reads).toEqual(['P1', 'P1'])
  })

  test('a version the summary already holds, or an older one, changes nothing and reads nothing', async () => {
    nav.search = 'project=P1'
    mount()
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V1))
    act(() => announceProjectWrite('P1', V1))
    act(() => announceProjectWrite('P1', '2026-11-01T09:00:00.000Z', row('P1', '2026-11-01T09:00:00.000Z', { stealthMode: true })))
    await settle()
    expect(reads).toEqual(['P1'])
    expect(screen.getByTestId('stealth')).toHaveTextContent('false')
  })

  test("another project's write changes nothing", async () => {
    nav.search = 'project=P1'
    mount()
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V1))
    act(() => announceProjectWrite('P2', V2, row('P2', V2, { stealthMode: true })))
    await settle()
    expect(screen.getByTestId('project')).toHaveTextContent('P1')
    expect(screen.getByTestId('stealth')).toHaveTextContent('false')
    expect(reads).toEqual(['P1'])
  })

  test('a re-read that got no answer is made at the next navigation', async () => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    nav.search = 'project=P1'
    const { rerender } = mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByTestId('version')).toHaveTextContent(V1)

    rows.P1 = 'throw'
    act(() => announceProjectWrite('P1', V2))
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    const afterBlip = reads.length
    expect(afterBlip).toBe(6)
    expect(screen.getByTestId('version')).toHaveTextContent(V1)

    rows.P1 = row('P1', V2, { agentRequireToolConfirmation: false })
    navigate(rerender, '/insights', 'project=P1')
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads.length).toBe(afterBlip + 1)
    expect(screen.getByTestId('version')).toHaveTextContent(V2)

    // Read back: the next navigation reads nothing again.
    navigate(rerender, '/graph', 'project=P1')
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads.length).toBe(afterBlip + 1)
  })
})

describe('a read in flight and a write (W1 review, finding 5)', () => {
  test('a read answered before a write announced with its row lands after it: the newer summary stays', async () => {
    nav.search = 'project=P1'
    mount()
    await waitFor(() => expect(screen.getByTestId('version')).toHaveTextContent(V1))

    // An upload announces V2 without its row: the row is read again, answered as it stood then.
    rows.P1 = row('P1', V2)
    const deliver = gate('P1')
    act(() => announceProjectWrite('P1', V2))
    // Meanwhile the settings autosave answers V3 with its row, stealth on and tool confirmation off.
    const V3 = '2026-11-01T12:00:00.000Z'
    act(() => announceProjectWrite('P1', V3, row('P1', V3, { stealthMode: true, agentRequireToolConfirmation: false })))
    expect(screen.getByTestId('version')).toHaveTextContent(V3)

    await act(async () => { deliver(); await new Promise(r => setTimeout(r, 0)) })
    expect(reads).toEqual(['P1', 'P1'])
    expect(screen.getByTestId('version')).toHaveTextContent(V3)
    expect(screen.getByTestId('stealth')).toHaveTextContent('true')
    expect(screen.getByText('Auto-exec')).toBeInTheDocument()
  })

  test("a write without its row, while the URL moved on to another project: that project's read is kept", async () => {
    nav.pathname = '/projects/P1/settings'
    localStorage.setItem('redamon-current-project', 'P1')
    const { rerender } = mount()
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P1'))

    // To /graph of P2, whose read is slow; P1's upload finishes while it is in flight.
    const deliver = gate('P2')
    navigate(rerender, '/graph', 'project=P2')
    expect(reads).toEqual(['P1', 'P2'])
    act(() => announceProjectWrite('P1', V2))

    await act(async () => { deliver(); await new Promise(r => setTimeout(r, 0)) })
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P2'))
    expect(reads).toEqual(['P1', 'P2'])
  })
})

describe('a pick', () => {
  test('a list row picked where the URL names no project is read whole at once', async () => {
    nav.pathname = '/reports'
    window.history.replaceState(null, '', '/reports')
    mount()
    await settle()
    expect(reads).toEqual([])
    // A list row: GET /api/projects carries no stealth, tool confirmation or RoE columns.
    act(() => api!.setCurrentProject({ id: 'P2', name: 'Project P2', targetDomain: 'example.com', createdAt: V1, updatedAt: V1 }))
    await waitFor(() => expect(screen.getByTestId('stealth')).toHaveTextContent('false'))
    expect(reads).toEqual(['P2'])
    expect(window.location.search).toBe('')
  })

  test('a whole row (a save\'s answer) is taken as it is: no read', async () => {
    nav.search = 'project=P1'
    mount()
    await waitFor(() => expect(screen.getByTestId('project')).toHaveTextContent('P1'))
    act(() => api!.setCurrentProject({ ...row('P1', V2, { stealthMode: true }) } as never))
    await settle()
    expect(screen.getByTestId('stealth')).toHaveTextContent('true')
    expect(reads).toEqual(['P1'])
  })
})

describe('URL-only syncs use the history API (R#18)', () => {
  test('a pick on /graph writes ?project= with replaceState, keeps the other params, never router.replace', async () => {
    window.history.replaceState(null, '', '/graph?view=table#top')
    nav.search = 'view=table'
    mount()
    await settle()
    const replaceState = vi.spyOn(window.history, 'replaceState')
    act(() => api!.setCurrentProject(row('P2', V1) as never))
    expect(replaceState).toHaveBeenCalledWith(null, '', '/graph?view=table&project=P2#top')
    act(() => api!.setCurrentProject(null))
    expect(replaceState).toHaveBeenLastCalledWith(null, '', '/graph?view=table#top')
    expect(nav.router.replace).not.toHaveBeenCalled()
  })

  test('a clear where the URL names no project writes nothing', async () => {
    window.history.replaceState(null, '', '/reports')
    nav.pathname = '/reports'
    mount()
    await settle()
    const replaceState = vi.spyOn(window.history, 'replaceState')
    act(() => api!.setCurrentProject(null))
    expect(replaceState).not.toHaveBeenCalled()
    expect(nav.router.replace).not.toHaveBeenCalled()
  })
})
