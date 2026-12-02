/**
 * W2-D, "no refetch after a restore": the drawer finds the sessions it reopens in the conversation
 * list the page already read (the shared query), and opening a session from the history reads the
 * conversation, never the list it was picked from again. The list is read afresh only for a session
 * the cached one lacks (a chat started in another tab). Only the socket hook is a double.
 *
 * A restore's click mints the socket's ticket ahead only when the socket will open and the ticket
 * spends the person's own credentials (the owner, or RBAC_SHARING_ENABLED known off): a collaborator's
 * mint writes a `credits.used` row on the owner's project, so it waits for the socket to connect.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/AIAssistantDrawer.restoreReads.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, waitFor, act, fireEvent, screen } from '@testing-library/react'
import { useState } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'
import { ConnectionStatus } from '@/lib/websocket-types'
import { conversationKeys, type Conversation } from '@/hooks/useConversations'

const socket = vi.hoisted(() => ({ configs: [] as Array<{ enabled?: boolean; sessionId: string }>, primed: [] as string[] }))
vi.mock('@/hooks/useAgentWebSocket', () => ({
  useAgentWebSocket: (config: { enabled?: boolean; sessionId: string }) => {
    socket.configs.push(config)
    const noop = () => {}
    return {
      status: ConnectionStatus.DISCONNECTED, isConnected: false, reconnectAttempt: 0, error: null, lastClose: null, url: null,
      sendQuery: noop, sendApproval: () => false, sendToolConfirmation: () => false, sendFireteamMemberConfirmation: () => false,
      sendAnswer: () => false, sendGuidance: noop, sendSkillInject: noop, sendStop: noop, sendResume: noop, sendToolStop: noop,
      disconnect: noop, reconnect: noop, primeTicket: (sid: string) => { socket.primed.push(sid); return noop },
    }
  },
}))
vi.mock('@/hooks/useTheme', () => ({ useTheme: () => ({ isLight: false }) }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }), useOptionalProject: () => null }))
vi.mock('@/hooks/usePluginContributions', () => ({ usePluginContributions: () => ({ data: [] }) }))
// The session as /api/auth/me answers it; null is no AuthProvider (the switches not known).
const session = vi.hoisted(() => ({ value: null as null | { user: { id: string; flags: { sharing: boolean } } } }))
vi.mock('@/providers/AuthProvider', async (orig) => ({
  ...(await orig<typeof import('@/providers/AuthProvider')>()),
  useOptionalAuth: () => session.value,
}))

import { AgentDrawer } from './index'
import { saveProjectSession } from './sessionMemory'
import { ProjectAccessContext } from '@/providers/projectAccessContext'
import type { MyAccess } from '@/lib/authz/projectAccess'

const OWNER: MyAccess = { level: 'owner', toggles: { rawData: true }, via: 'owner', owner: { name: null, email: null } }
const COLLABORATOR: MyAccess = {
  level: 'write',
  toggles: { rawData: true, runScans: true, useAgent: true, exploit: false, manage: false },
  via: 'share',
  owner: { name: 'Owner', email: 'owner@example.com' },
}

const conv = (id: string, title: string): Conversation => ({
  id, sessionId: `s-${id}`, title, status: 'active', agentRunning: false, currentPhase: 'informational',
  iterationCount: 1, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z',
})
const recon = conv('c1', 'Recon of example.com')
const scan = conv('c2', 'Port scan of 192.0.2.10')
const later = conv('c3', 'Started in another tab')

let client: QueryClient
let served: Conversation[]
const listReads = () => vi.mocked(fetch).mock.calls.map(([u]) => String(u)).filter((u) => u.startsWith('/api/conversations?'))

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn()
  window.localStorage.clear()
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  served = [recon, scan]
  // What the page read on load, a moment ago.
  client.setQueryData(conversationKeys.list('p1'), [recon, scan])
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const opened = /^\/api\/conversations\/(c\d)$/.exec(url)?.[1]
    const body = url.startsWith('/api/conversations?') ? served
      : opened ? { ...[recon, scan, later].find((c) => c.id === opened), messages: [] }
      : url.includes('/fireteams') ? { fireteams: [] }
      : url.includes('chat-skills') || url.includes('attack-skills') || url.includes('/models') ? []
      : {}
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  socket.configs = []
  socket.primed = []
  session.value = null
  window.localStorage.clear()
})

function Page({ onSwitch, open = true }: { onSwitch: (sid: string) => void; open?: boolean }) {
  const [sessionId, setSessionId] = useState('s-fresh')
  return (
    <AgentDrawer
      isOpen={open}
      ownRunActive
      onClose={() => {}}
      userId="u1"
      projectId="p1"
      sessionId={sessionId}
      onResetSession={() => { setSessionId('s-new'); return 's-new' }}
      onSwitchSession={(sid) => { onSwitch(sid); setSessionId(sid) }}
    />
  )
}

/** `access`: the person's own access to p1 as the project read answered it (null: the read carried none). */
function mount(onSwitch: (sid: string) => void = () => {}, open = true, access: MyAccess | null = OWNER) {
  return render(
    <QueryClientProvider client={client}>
      <ProjectAccessContext.Provider value={{ projectId: 'p1', myAccess: access }}>
        <ToastProvider>
          <AlertProvider>
            <Page onSwitch={onSwitch} open={open} />
          </AlertProvider>
        </ToastProvider>
      </ProjectAccessContext.Provider>
    </QueryClientProvider>,
  )
}

describe('no list read after a restore (W2-D)', () => {
  test("the drawer's first open reopens the project's last session from the list the page read", async () => {
    saveProjectSession('p1', 'c2')
    const onSwitch = vi.fn()
    mount(onSwitch)
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'), { timeout: 5000 })
    expect(listReads()).toEqual([])
  })

  test('opening a session from the history reads that conversation, not the list it was picked from', async () => {
    const onSwitch = vi.fn()
    mount(onSwitch)
    await screen.findByLabelText('Session history', {}, { timeout: 5000 })
    fireEvent.click(screen.getByLabelText('Session history'))
    // The history reads the list once as it comes on screen.
    await waitFor(() => expect(listReads()).toHaveLength(1))
    fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'))
    // Let anything the open set going finish: the history closed, nothing reads the list again.
    await act(async () => { await new Promise((r) => setTimeout(r, 200)) })
    expect(vi.mocked(fetch).mock.calls.map(([u]) => String(u))).toContain('/api/conversations/c2')
    expect(listReads()).toHaveLength(1)
  })

  test('a saved session the cached list lacks (started in another tab) is read afresh, once, before it is called gone', async () => {
    saveProjectSession('p1', 'c3')
    served = [later, recon, scan]
    const onSwitch = vi.fn()
    mount(onSwitch)
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c3'), { timeout: 5000 })
    expect(listReads()).toEqual(['/api/conversations?projectId=p1'])
  })
})

describe("a restore mints its socket's ticket ahead only when that socket will open (R#2)", () => {
  test('a session opened from the history in the open drawer: its ticket is asked for at the click', async () => {
    const onSwitch = vi.fn()
    mount(onSwitch)
    fireEvent.click(await screen.findByLabelText('Session history', {}, { timeout: 5000 }))
    fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
    expect(socket.primed).toEqual(['s-c2'])
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'))
  })

  test('the drawer mounted closed reopening an idle session: its socket stays shut, so no ticket is minted', async () => {
    saveProjectSession('p1', 'c2')
    const onSwitch = vi.fn()
    mount(onSwitch, false)
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'), { timeout: 5000 })
    expect(socket.configs.at(-1)?.enabled).toBe(false)
    expect(socket.primed).toEqual([])
  })

  test("a collaborator's click mints nothing ahead: the ticket spends the owner's credentials, so it waits for the socket", async () => {
    const onSwitch = vi.fn()
    mount(onSwitch, true, COLLABORATOR)
    fireEvent.click(await screen.findByLabelText('Session history', {}, { timeout: 5000 }))
    fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'))
    expect(socket.primed).toEqual([])
    // The socket of the session opened is the one that asks for the ticket, as before the early mint.
    expect(socket.configs.at(-1)).toMatchObject({ enabled: true, sessionId: 's-c2' })
  })

  test('RBAC_SHARING_ENABLED off (no access on the read, the switch known off): the click mints ahead', async () => {
    session.value = { user: { id: 'u1', flags: { sharing: false } } }
    const onSwitch = vi.fn()
    mount(onSwitch, true, null)
    fireEvent.click(await screen.findByLabelText('Session history', {}, { timeout: 5000 }))
    fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
    expect(socket.primed).toEqual(['s-c2'])
    await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'))
  })

  test('no access on the read and the switch on, or not known yet: nothing is minted ahead', async () => {
    for (const known of [{ user: { id: 'u1', flags: { sharing: true } } }, null]) {
      session.value = known
      const onSwitch = vi.fn()
      const view = mount(onSwitch, true, null)
      fireEvent.click(await screen.findByLabelText('Session history', {}, { timeout: 5000 }))
      fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
      await waitFor(() => expect(onSwitch).toHaveBeenCalledWith('s-c2'))
      expect(socket.primed).toEqual([])
      view.unmount()
      window.localStorage.clear()
    }
  })

  test("another person's session is opened read-only: no ticket is minted for it", async () => {
    const theirs = { ...scan, access: { mine: false, readOnly: true, shared: true, by: 'Bob', authorDeleted: false } }
    client.setQueryData(conversationKeys.list('p1'), [recon, theirs])
    served = [recon, theirs]
    mount()
    fireEvent.click(await screen.findByLabelText('Session history', {}, { timeout: 5000 }))
    fireEvent.click(await screen.findByText('Port scan of 192.0.2.10'))
    await waitFor(() => expect(vi.mocked(fetch).mock.calls.map(([u]) => String(u))).toContain('/api/conversations/c2'))
    expect(socket.primed).toEqual([])
  })
})
