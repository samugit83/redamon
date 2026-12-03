/**
 * R#7: the drawer loads lazily, yet a run of the viewer's that is going when /graph loads keeps its
 * socket with the drawer closed. The gate mounts the real drawer closed; the drawer reopens the
 * project's last session (running), which turns the socket on, and the run's write events still
 * refetch the graph. Only the socket hook is a double: it records what the drawer asks of it.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/LazyAgentDrawer.run.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, waitFor, act } from '@testing-library/react'
import type { ComponentProps } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AlertProvider, ToastProvider } from '@/components/ui'
import { ConnectionStatus, MessageType, type ServerMessage } from '@/lib/websocket-types'

const socket = vi.hoisted(() => ({
  configs: [] as Array<{ enabled?: boolean; sessionId: string; onMessage?: (m: ServerMessage) => void }>,
}))
vi.mock('@/hooks/useAgentWebSocket', () => ({
  useAgentWebSocket: (config: (typeof socket.configs)[number]) => {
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

const running = {
  id: 'c-run', sessionId: 's-run', title: 'Run', status: 'active', agentRunning: true, currentPhase: 'informational',
  iterationCount: 2, activeSkillId: '', createdAt: '2026-11-13T12:00:00Z', updatedAt: '2026-11-13T12:00:00Z',
}

beforeEach(() => {
  // jsdom lays nothing out; the chat scrolls to its end on every change.
  Element.prototype.scrollIntoView = vi.fn()
  window.localStorage.clear()
  saveProjectSession('p1', 'c-run')
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const body = url.startsWith('/api/conversations?') ? [running]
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

function page(
  onRefetchGraph: () => void,
  onSwitchSession: (sid: string) => void,
  over: Partial<ComponentProps<typeof AgentDrawer>> = {},
) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <AlertProvider>
          <AgentDrawer
            isOpen={false}
            ownRunActive
            {...over}
            onClose={() => {}}
            userId="u1"
            projectId="p1"
            sessionId="s-fresh"
            onResetSession={() => 's-other'}
            onSwitchSession={onSwitchSession}
            onRefetchGraph={onRefetchGraph}
          />
        </AlertProvider>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

describe('a run going when /graph loads, with the drawer closed (R#7)', () => {
  test('the drawer mounts closed, reopens the running session and turns its socket on; write events refetch the graph', async () => {
    const onRefetchGraph = vi.fn()
    const onSwitchSession = vi.fn()
    page(onRefetchGraph, onSwitchSession)

    await waitFor(() => expect(onSwitchSession).toHaveBeenCalledWith('s-run'), { timeout: 5000 })
    await waitFor(() => expect(socket.configs.at(-1)?.enabled).toBe(true))

    act(() => {
      socket.configs.at(-1)!.onMessage!({
        type: MessageType.TOOL_COMPLETE,
        payload: { tool_name: 'execute_nuclei', success: true, output_summary: 'ok', step_id: 'S1' },
      } as unknown as ServerMessage)
    })
    await waitFor(() => expect(onRefetchGraph).toHaveBeenCalled(), { timeout: 2000 })
  })

  test('a node query handed over at the first open keeps its fresh session: the last one is not reopened over it', async () => {
    const onSwitchSession = vi.fn()
    page(vi.fn(), onSwitchSession, {
      isOpen: true, ownRunActive: false,
      pendingNodeQuery: { token: 1, nodeLabel: 'Domain', context: 'example.com', request: 'Summarize' },
    })
    await waitFor(() => expect(socket.configs.length).toBeGreaterThan(0))
    await new Promise((r) => setTimeout(r, 100))
    expect(onSwitchSession).not.toHaveBeenCalled()
    expect(vi.mocked(fetch).mock.calls.map(([u]) => String(u))).not.toContain('/api/conversations/c-run')
  })
})
