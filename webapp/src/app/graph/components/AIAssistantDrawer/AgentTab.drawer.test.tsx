/**
 * The drawer's side of the agent's full-screen tab (/graph/agent):
 * - the drawer's header links its session's tab (a link, so a middle-click opens it too) and keeps its
 *   close button; in the tab the header has neither, sits in the tab's bar, and its Workspace button
 *   shows or hides the Workspace pane;
 * - each of the person's own history rows links its own tab; another person's never does;
 * - a session another tab holds says so, in the header and in place of the composer, until "Use here".
 *
 * Run: npx vitest run src/app/graph/components/AIAssistantDrawer/AgentTab.drawer.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { screen, cleanup, fireEvent, within } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ConnectionStatus } from '@/lib/websocket-types'
import type { Conversation } from '@/hooks/useConversations'

vi.mock('@/hooks/useTheme', () => ({ useTheme: () => ({ isLight: false }) }))

import { DrawerHeader } from './DrawerHeader'
import { ConversationHistory } from './ConversationHistory'
import { SessionElsewhereNotice } from './SessionElsewhereNotice'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const headerProps = {
  status: ConnectionStatus.CONNECTED,
  reconnectAttempt: 0,
  sessionId: 'session_0123456789abcdef',
  requireToolConfirmation: true,
  hasOtherChains: false,
  isOtherChainsHidden: false,
  showHistory: false,
  setShowHistory: () => {},
  handleNewChat: () => {},
  handleDownloadMarkdown: () => {},
  chatItems: [],
  tokenTotals: { input: 0, output: 0 },
  onClose: () => {},
  onOpenFileSystem: () => {},
  conversations: [],
  handleSelectConversation: () => {},
  handleDeleteConversation: () => {},
  handleHistoryNewChat: () => {},
}

const EXPAND = 'Open this session full screen in a new tab'

describe('the drawer header', () => {
  test('links the session\'s full-screen tab, in a new tab, and keeps its close button', () => {
    render(<DrawerHeader {...headerProps} expandHref="/graph/agent?project=p1&session=s1" />)
    const link = screen.getByRole('link', { name: EXPAND })
    expect(link).toHaveAttribute('href', '/graph/agent?project=p1&session=s1')
    expect(link).toHaveAttribute('target', '_blank')
    expect(link.getAttribute('rel')).toContain('noopener')
    expect(screen.getByRole('button', { name: 'Close assistant' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open Workspace' })).toBeInTheDocument()
  })

  test('in the tab: drawn in its slot, no close or expand, and the Workspace button is a toggle', () => {
    const slot = document.createElement('div')
    document.body.appendChild(slot)
    const toggle = vi.fn()
    const { rerender } = render(
      <DrawerHeader {...headerProps} variant="tab" headerSlot={slot} workspaceShown onOpenFileSystem={toggle}
        expandHref="/graph/agent?project=p1" headerExtra={<span>theme switch</span>} />,
    )
    const bar = within(slot)
    expect(bar.getByText('AI Agent')).toBeInTheDocument()
    expect(bar.getByText('theme switch')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: EXPAND })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Close assistant' })).toBeNull()

    const hide = bar.getByRole('button', { name: 'Hide the Workspace' })
    expect(hide).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(hide)
    expect(toggle).toHaveBeenCalledOnce()

    rerender(<DrawerHeader {...headerProps} variant="tab" headerSlot={slot} workspaceShown={false} onOpenFileSystem={toggle} />)
    expect(bar.getByRole('button', { name: 'Show the Workspace' })).toHaveAttribute('aria-pressed', 'false')
    slot.remove()
  })

  test('in the tab, nothing is drawn until its slot exists', () => {
    render(<DrawerHeader {...headerProps} variant="tab" headerSlot={null} />)
    expect(screen.queryByText('AI Agent')).toBeNull()
  })

  test('a session another tab holds says so instead of "Disconnected"', () => {
    render(<DrawerHeader {...headerProps} status={ConnectionStatus.DISCONNECTED} openElsewhere />)
    expect(screen.getByText('Open in another tab')).toBeInTheDocument()
    expect(screen.queryByText('Disconnected')).toBeNull()
  })
})

const row = (id: string, sessionId: string, access?: Conversation['access']): Conversation => ({
  id, sessionId, title: `Chat ${id}`, status: 'active', agentRunning: false, currentPhase: 'informational',
  iterationCount: 0, activeSkillId: '', createdAt: '2026-11-03T00:00:00Z', updatedAt: '2026-11-03T00:00:00Z',
  ...(access ? { access } : {}),
})

describe('the history', () => {
  const tabHref = (c: Conversation) => `/graph/agent?project=p1&session=${c.sessionId}`
  const LINK = /^Open "Chat c\d" full screen in a new tab$/

  test('each of the person\'s own sessions links its tab; clicking it does not open the row here', () => {
    const onSelect = vi.fn()
    render(
      <ConversationHistory conversations={[row('c1', 's1'), row('c2', 's2', { mine: true } as Conversation['access'])]}
        currentSessionId="s9" onBack={() => {}} onSelect={onSelect} onDelete={() => {}} onNewChat={() => {}} tabHref={tabHref} />,
    )
    const links = screen.getAllByRole('link', { name: LINK })
    expect(links.map((l) => l.getAttribute('href'))).toEqual([
      '/graph/agent?project=p1&session=s1', '/graph/agent?project=p1&session=s2',
    ])
    expect(links[0]).toHaveAttribute('target', '_blank')
    fireEvent.click(links[0])
    expect(onSelect).not.toHaveBeenCalled()
  })

  test('another person\'s session has none', () => {
    render(
      <ConversationHistory
        conversations={[row('c3', 's3', { mine: false, readOnly: true } as Conversation['access'])]}
        currentSessionId="s9" onBack={() => {}} onSelect={() => {}} onDelete={() => {}} onNewChat={() => {}} tabHref={tabHref} />,
    )
    expect(screen.queryByRole('link', { name: LINK })).toBeNull()
  })
})

describe('a session open in another tab', () => {
  test('the notice takes it back', () => {
    const onUseHere = vi.fn()
    render(<SessionElsewhereNotice onUseHere={onUseHere} />)
    expect(screen.getByRole('status')).toHaveTextContent('This session is open in another tab.')
    fireEvent.click(screen.getByRole('button', { name: 'Use here' }))
    expect(onUseHere).toHaveBeenCalledOnce()
  })

  // The drawer itself needs a page of providers; its wiring is read from the source.
  test('the drawer shows it in place of the composer, and "Use here" reconnects and reads the chat again', () => {
    const src = readFileSync(join(__dirname, 'AIAssistantDrawer.tsx'), 'utf8')
    expect(src).toMatch(/openElsewhere \? \(\s*<SessionElsewhereNotice onUseHere=\{takeSessionHere\} \/>/)
    const takeBack = src.slice(src.indexOf('const takeSessionHere'), src.indexOf('}, [reconnect, reopenOnScreen, sessionId])'))
    expect(takeBack).toContain('reconnect()')
    expect(takeBack).toContain('void reopenOnScreen(sessionId)')
  })

  test('the tab opens its own chat, never the project\'s last one, and the expand link names only a saved chat of the person\'s', () => {
    const src = readFileSync(join(__dirname, 'AIAssistantDrawer.tsx'), 'utf8')
    expect(src).toContain('if (!handedOverAtMount && restoreAtMount) void restoreForProject({ atMount: true })')
    expect(src).toContain('agentTabHref(projectId, conversationId && !readOnlyView ? sessionId : null)')
  })
})
