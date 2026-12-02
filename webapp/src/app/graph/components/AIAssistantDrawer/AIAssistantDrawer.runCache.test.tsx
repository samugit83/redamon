/**
 * W2-D: what the drawer's socket says of its session's run is written into the conversation queries
 * the toolbar reads (the running rows, the list), with no read of either: a run that ends leaves the
 * running rows at once, a phase reaches the toolbar's badge, a reconnect that finds the run going puts
 * it back. Only the socket hook is a double: it records what the drawer asks of it and lets the test
 * deliver the agent's messages.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/AIAssistantDrawer.runCache.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, waitFor, act } from '@testing-library/react'
import { useState } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'
import { ConnectionStatus, MessageType, type ConnectedPayload, type ServerMessage } from '@/lib/websocket-types'
import { conversationKeys, type Conversation } from '@/hooks/useConversations'

type SocketConfig = {
  enabled?: boolean
  sessionId: string
  onMessage?: (m: ServerMessage) => void
  onConnect?: (p: ConnectedPayload) => void
}
const socket = vi.hoisted(() => ({ configs: [] as SocketConfig[] }))
vi.mock('@/hooks/useAgentWebSocket', () => ({
  useAgentWebSocket: (config: SocketConfig) => {
    socket.configs.push(config)
    const noop = () => {}
    return {
      status: ConnectionStatus.DISCONNECTED, isConnected: false, reconnectAttempt: 0, error: null, lastClose: null, url: null,
      sendQuery: noop, sendApproval: () => false, sendToolConfirmation: () => false, sendFireteamMemberConfirmation: () => false,
      sendAnswer: () => false, sendGuidance: noop, sendSkillInject: noop, sendStop: noop, sendResume: noop, sendToolStop: noop,
      disconnect: noop, reconnect: noop, primeTicket: () => noop,
    }
  },
}))
vi.mock('@/hooks/useTheme', () => ({ useTheme: () => ({ isLight: false }) }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }), useOptionalProject: () => null }))
vi.mock('@/hooks/usePluginContributions', () => ({ usePluginContributions: () => ({ data: [] }) }))

import { AgentDrawer } from './index'
import { saveProjectSession } from './sessionMemory'

const running: Conversation = {
  id: 'c-run', sessionId: 's-run', title: 'Run', status: 'active', agentRunning: true, currentPhase: 'informational',
  iterationCount: 2, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z',
}
const idle: Conversation = { ...running, id: 'c-idle', sessionId: 's-idle', title: 'Idle', agentRunning: false }

let client: QueryClient
const conversationReads = () =>
  vi.mocked(fetch).mock.calls.map(([u]) => String(u)).filter((u) => u.startsWith('/api/conversations?'))

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn()
  window.localStorage.clear()
  saveProjectSession('p1', 'c-run')
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  // What the page had read on load: the list and the running rows.
  client.setQueryData(conversationKeys.list('p1'), [running, idle])
  client.setQueryData(conversationKeys.running('p1'), [running])
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const body = url.startsWith('/api/conversations?') ? [running, idle]
      : url === '/api/conversations/c-run' ? { ...running, messages: [] }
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
  window.localStorage.clear()
})

/** The page's part: it holds the session id the drawer switches. */
function Page() {
  const [sessionId, setSessionId] = useState('s-fresh')
  return (
    <AgentDrawer
      isOpen={false}
      ownRunActive
      onClose={() => {}}
      userId="u1"
      projectId="p1"
      sessionId={sessionId}
      onResetSession={() => { setSessionId('s-other'); return 's-other' }}
      onSwitchSession={setSessionId}
    />
  )
}

function mount() {
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <AlertProvider>
          <Page />
        </AlertProvider>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

const runningRows = () => client.getQueryData<Conversation[]>(conversationKeys.running('p1'))!
const listedRow = (id: string) => client.getQueryData<Conversation[]>(conversationKeys.list('p1'))!.find((c) => c.id === id)
const live = () => socket.configs.at(-1)!

async function onTheRun() {
  mount()
  await waitFor(() => expect(live().sessionId).toBe('s-run'), { timeout: 5000 })
  await waitFor(() => expect(live().enabled).toBe(true))
}

describe("the socket's run state goes into the conversation queries (W2-D)", () => {
  test('a run that ends on the socket leaves the running rows and is idle in the list, with no read', async () => {
    await onTheRun()
    const readsBefore = conversationReads().length
    act(() => { live().onMessage!({ type: MessageType.TASK_COMPLETE, payload: { message: 'done', final_phase: 'informational', total_iterations: 2 } } as unknown as ServerMessage) })
    await waitFor(() => expect(runningRows()).toEqual([]))
    expect(listedRow('c-run')?.agentRunning).toBe(false)
    expect(listedRow('c-idle')).toEqual(idle)
    expect(conversationReads()).toHaveLength(readsBefore)
  })

  test("a phase the socket reports is the toolbar's at once", async () => {
    await onTheRun()
    const readsBefore = conversationReads().length
    act(() => { live().onMessage!({ type: MessageType.PHASE_UPDATE, payload: { current_phase: 'exploitation', iteration_count: 5 } } as unknown as ServerMessage) })
    await waitFor(() => expect(runningRows()[0]).toMatchObject({ id: 'c-run', currentPhase: 'exploitation', iterationCount: 5 }))
    expect(conversationReads()).toHaveLength(readsBefore)
  })

  test('a reconnect that finds the run over, then a later one that finds it going, are each written in', async () => {
    await onTheRun()
    const readsBefore = conversationReads().length
    await act(async () => { live().onConnect!({ session_id: 's-run', message: '', timestamp: '', agent_running: false }) })
    await waitFor(() => expect(runningRows()).toEqual([]))
    await act(async () => { live().onConnect!({ session_id: 's-run', message: '', timestamp: '', agent_running: true }) })
    await waitFor(() => expect(runningRows().map((c) => c.id)).toEqual(['c-run']))
    expect(conversationReads()).toHaveLength(readsBefore)
  })
})
