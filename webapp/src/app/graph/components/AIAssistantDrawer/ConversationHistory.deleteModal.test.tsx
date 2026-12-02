/**
 * The session delete's keep-or-delete modal, from the history's trash button:
 *   - the modal replaces the inline confirm; "Keep the N vulnerabilities the agent found" is the default;
 *   - "Also delete the ones found only in this session" with how many go and why the others stay, and
 *     the list of the deletable ones; the chosen mode reaches onDelete;
 *   - disabled without graph:edit ("Only a project manager can delete findings"), and when nothing is
 *     deletable; no choice at all when the session found nothing;
 *   - a preview that fails: a warning naming its cause, keep only, and the delete still works;
 *   - the flow below the modal: useConversationRestoration and useConversations carry the mode to the
 *     DELETE body, and the counts of an "Also delete" reach the drawer's toast text.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/ConversationHistory.deleteModal.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, renderHook, act, cleanup } from '@testing-library/react'
import { ConversationHistory } from './ConversationHistory'
import { useConversationRestoration } from './hooks/useConversationRestoration'
import { agentVulnerabilitiesDeletedText } from './drawerNotices'
import { useConversations, type Conversation } from '@/hooks/useConversations'
import type { AgentVulnerabilityPreviewResponse } from '@/lib/agentVulnerabilities/types'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

const queryWrapper = () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return { wrapper: ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider> }
}

const conv: Conversation = {
  id: 'c1', sessionId: 's-c1', title: 'SQLi hunt on the API', status: 'active', agentRunning: false,
  currentPhase: 'informational', iterationCount: 3, activeSkillId: '',
  createdAt: '2026-11-20T12:00:00Z', updatedAt: '2026-11-20T12:00:00Z',
}

function preview(over: Partial<AgentVulnerabilityPreviewResponse['agentVulnerabilities']> = {}, canDeleteFindings = true): AgentVulnerabilityPreviewResponse {
  return {
    canDeleteFindings,
    chain: { steps: 14, findings: 9 },
    agentVulnerabilities: {
      total: 4, exclusive: 3, shared: 1, protected: 1, deletable: 2,
      rows: [
        { id: 'agent-1', name: 'SQL injection in id', severity: 'high', host: 'api.example.test' },
        { id: 'agent-2', name: null, severity: null, host: 'api.example.test' },
      ],
      ...over,
    },
  }
}

function stubPreview(answer: Response | (() => Promise<Response>)) {
  const fetchMock = vi.fn<(url: RequestInfo | URL, init?: RequestInit) => Promise<Response>>(
    async () => (typeof answer === 'function' ? answer() : answer),
  )
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

function openModal(onDelete = vi.fn(async () => {})) {
  render(<ConversationHistory conversations={[conv]} currentSessionId="none" onBack={vi.fn()} onSelect={vi.fn()}
    onDelete={onDelete} onNewChat={vi.fn()} />)
  fireEvent.click(screen.getByTitle('Delete session'))
  return onDelete
}

const keepOption = () => screen.getByRole('radio', { name: /Keep the/ })
const deleteOption = () => screen.getByRole('radio', { name: /Also delete the ones found only in this session/ })
const deleteButton = () => screen.getByRole('button', { name: 'Delete' })

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the modal opens from the trash button', () => {
  test('its title names the session; the chain size and the preview come from the preview route', async () => {
    const fetchMock = stubPreview(json(preview()))
    openModal()
    expect(screen.getByRole('dialog', { name: 'Delete "SQLi hunt on the API"?' })).toBeInTheDocument()
    expect(fetchMock.mock.calls[0][0]).toBe('/api/conversations/c1/agent-vulnerabilities')
    expect(await screen.findByText('This deletes the chat, its attack chain (14 steps) and its 9 chain findings.')).toBeInTheDocument()
    expect(screen.getByText('The agent added 4 vulnerabilities to the Priority Board from this session.')).toBeInTheDocument()
  })

  test('Cancel closes it and deletes nothing', async () => {
    stubPreview(json(preview()))
    const onDelete = openModal()
    await screen.findByText(/The agent added/)
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(onDelete).not.toHaveBeenCalled()
  })

  test('while the preview loads it says so, and Delete keeps the vulnerabilities', async () => {
    let answer!: (r: Response) => void
    stubPreview(() => new Promise<Response>(resolve => { answer = resolve }))
    const onDelete = openModal()
    expect(screen.getByRole('status')).toHaveTextContent('Checking the vulnerabilities the agent found in this session')
    expect(screen.queryByRole('radiogroup')).toBeNull()
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
    answer(json(preview()))
  })
})

describe('the two options', () => {
  test('keep is selected by default and is what Delete sends', async () => {
    stubPreview(json(preview()))
    const onDelete = openModal()
    await screen.findByText(/The agent added/)
    expect(keepOption()).toBeChecked()
    expect(screen.getByText('Keep the 4 vulnerabilities the agent found (recommended)')).toBeInTheDocument()
    expect(screen.getByText('They stay on the board, attached to their hosts. Only the chat evidence is removed.')).toBeInTheDocument()
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  test('"Also delete": how many go, why the others stay, the list; Delete sends delete', async () => {
    stubPreview(json(preview()))
    const onDelete = openModal()
    await screen.findByText(/The agent added/)
    expect(deleteOption()).toBeEnabled()
    expect(screen.getByText('2 will be deleted.')).toBeInTheDocument()
    expect(screen.getByText('1 is kept: another session also found it.')).toBeInTheDocument()
    expect(screen.getByText('1 is kept: a person recorded a verdict, a mute or a fix item on it.')).toBeInTheDocument()
    expect(screen.getByText('Show the 2')).toBeInTheDocument()
    expect(screen.getByText('SQL injection in id · high · api.example.test')).toBeInTheDocument()
    expect(screen.getByText('agent-2 · api.example.test')).toBeInTheDocument()
    fireEvent.click(deleteOption())
    expect(deleteOption()).toBeChecked()
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'delete'))
  })

  test('more deletable than listed: "and N more"; plurals for several kept', async () => {
    stubPreview(json(preview({ total: 60, exclusive: 57, shared: 3, protected: 2, deletable: 55 })))
    openModal()
    expect(await screen.findByText('and 53 more')).toBeInTheDocument()
    expect(screen.getByText('3 are kept: another session also found them.')).toBeInTheDocument()
    expect(screen.getByText('2 are kept: a person recorded a verdict, a mute or a fix item on them.')).toBeInTheDocument()
  })

  test('without graph:edit the second option is disabled with the reason, and Delete keeps', async () => {
    stubPreview(json(preview({}, false)))
    const onDelete = openModal()
    await screen.findByText(/The agent added/)
    expect(deleteOption()).toBeDisabled()
    expect(screen.getByText('Only a project manager can delete findings.')).toBeInTheDocument()
    expect(screen.queryByText('2 will be deleted.')).toBeNull()
    fireEvent.click(deleteOption())
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
  })

  test('every one shared or protected: nothing to delete, the option disabled', async () => {
    stubPreview(json(preview({ total: 2, exclusive: 1, shared: 1, protected: 1, deletable: 0, rows: [] })))
    openModal()
    await screen.findByText(/The agent added/)
    expect(deleteOption()).toBeDisabled()
    expect(screen.getByText('None can be deleted.')).toBeInTheDocument()
  })

  test('a session that found nothing: only the first paragraph and the buttons', async () => {
    stubPreview(json(preview({ total: 0, exclusive: 0, shared: 0, protected: 0, deletable: 0, rows: [] })))
    const onDelete = openModal()
    await screen.findByText('This deletes the chat, its attack chain (14 steps) and its 9 chain findings.')
    expect(screen.queryByRole('radiogroup')).toBeNull()
    expect(screen.queryByText(/The agent added/)).toBeNull()
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
  })

  test('while the delete runs both buttons are disabled; the modal closes when it settles', async () => {
    stubPreview(json(preview()))
    let finish!: () => void
    const onDelete = vi.fn(() => new Promise<void>(resolve => { finish = resolve }))
    openModal(onDelete)
    await screen.findByText(/The agent added/)
    fireEvent.click(deleteButton())
    expect(screen.getByRole('button', { name: 'Deleting…' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled()
    await act(async () => { finish() })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})

describe('the preview failing', () => {
  test('a warning with the cause, keep only, and the delete still works', async () => {
    stubPreview(json({ error: 'Could not read the vulnerabilities the agent found in this session', code: 'Neo.TransientError.General.DatabaseUnavailable' }, 500))
    const onDelete = openModal()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not read the vulnerabilities the agent found in this session')
    expect(alert).toHaveTextContent('Neo.TransientError.General.DatabaseUnavailable')
    expect(alert).toHaveTextContent('HTTP 500')
    expect(alert).toHaveTextContent('The vulnerabilities the agent found in this session will be kept.')
    expect(screen.queryByRole('radiogroup')).toBeNull()
    expect(screen.getByText('This deletes the chat and its attack chain.')).toBeInTheDocument()
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
  })

  test('the network failing: the same keep-only path', async () => {
    stubPreview(() => Promise.reject(new TypeError('Failed to fetch')))
    const onDelete = openModal()
    await screen.findByRole('alert')
    fireEvent.click(deleteButton())
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith('c1', 'keep'))
  })
})

describe('the mode below the modal', () => {
  test('useConversationRestoration passes the mode to the delete', async () => {
    const deleteConversation = vi.fn(async () => true)
    const d = { ...baseDeps(), deleteConversation } as never as Parameters<typeof useConversationRestoration>[0]
    const { result } = renderHook(() => useConversationRestoration(d))
    await act(async () => { await result.current.handleDeleteConversation('c1', 'delete') })
    await act(async () => { await result.current.handleDeleteConversation('c2') })
    expect(deleteConversation.mock.calls).toEqual([['c1', 'delete'], ['c2', 'keep']])
  })

  test('useConversations sends the mode as JSON and reports the counts of an "Also delete"', async () => {
    const fetchMock = vi.fn(async (_url: unknown, init?: RequestInit) => {
      const mode = JSON.parse(String(init?.body)).agentVulnerabilities
      return json(mode === 'delete'
        ? { success: true, agentVulnerabilities: { mode: 'delete', deleted: 2, keptShared: 1, keptProtected: 0 } }
        : { success: true })
    })
    vi.stubGlobal('fetch', fetchMock)
    const onAgentVulnerabilitiesDeleted = vi.fn()
    const { result } = renderHook(() => useConversations('p1', 'u1', { onAgentVulnerabilitiesDeleted }), queryWrapper())
    await act(async () => { expect(await result.current.deleteConversation('c1', 'delete')).toBe(true) })
    await act(async () => { expect(await result.current.deleteConversation('c2')).toBe(true) })
    expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method, (init?.headers as Record<string, string>)['Content-Type'], JSON.parse(String(init?.body))])).toEqual([
      ['/api/conversations/c1', 'DELETE', 'application/json', { agentVulnerabilities: 'delete' }],
      ['/api/conversations/c2', 'DELETE', 'application/json', { agentVulnerabilities: 'keep' }],
    ])
    expect(onAgentVulnerabilitiesDeleted.mock.calls).toEqual([[{ mode: 'delete', deleted: 2, keptShared: 1, keptProtected: 0 }]])
  })

  test('a refused "Also delete" (403) is a failed delete: the conversation stays and the error is reported', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ error: 'Only a project manager can delete findings', code: 'findings_delete_forbidden' }, 403)))
    const onError = vi.fn()
    const { result } = renderHook(() => useConversations('p1', 'u1', { onError }), queryWrapper())
    await act(async () => { expect(await result.current.deleteConversation('c1', 'delete')).toBe(false) })
    expect(onError.mock.calls[0][0]).toBe('delete')
    expect(onError.mock.calls[0][1].message).toContain('findings_delete_forbidden')
  })

  test('the toast text: how many went and why the others stayed', () => {
    expect(agentVulnerabilitiesDeletedText({ mode: 'delete', deleted: 2, keptShared: 1, keptProtected: 3 })).toBe(
      'Session deleted with 2 vulnerabilities the agent found only there. 1 vulnerability kept: another session also found it. '
      + '3 vulnerabilities kept: a person recorded a verdict, a mute or a fix item on them.',
    )
    expect(agentVulnerabilitiesDeletedText({ mode: 'delete', deleted: 0, keptShared: 0, keptProtected: 1 })).toBe(
      'Session deleted. No vulnerability was deleted. 1 vulnerability kept: a person recorded a verdict, a mute or a fix item on it.',
    )
  })
})

function baseDeps() {
  return {
    loadConversation: vi.fn(async () => null),
    fetchConversations: vi.fn(async () => []),
    onSwitchSession: vi.fn(),
    onRefetchGraph: vi.fn(),
    projectId: 'p1',
    userId: 'u1',
    setChatItems: vi.fn(),
    rebuildChatItems: vi.fn(),
    setCurrentPhase: vi.fn(),
    setAttackPathType: vi.fn(),
    setIterationCount: vi.fn(),
    setIsLoading: vi.fn(),
    setIsStopped: vi.fn(),
    setTodoList: vi.fn(),
    isRestoringConversation: { current: false },
    shouldAutoScroll: { current: false },
    setAwaitingApproval: vi.fn(),
    setApprovalRequest: vi.fn(),
    setAwaitingQuestion: vi.fn(),
    setQuestionRequest: vi.fn(),
    setAwaitingToolConfirmation: vi.fn(),
    setToolConfirmationRequest: vi.fn(),
    awaitingApprovalRef: { current: false },
    awaitingQuestionRef: { current: false },
    awaitingToolConfirmationRef: { current: false },
    pendingApprovalToolId: { current: null },
    pendingApprovalWaveId: { current: null },
    setActiveSkill: vi.fn(),
    updateConvMeta: vi.fn(async () => {}),
    handleNewChat: vi.fn(),
  }
}

describe('the list at its limit (W1 review, finding 4)', () => {
  const renderList = (n: number) => render(
    <ConversationHistory
      conversations={Array.from({ length: n }, (_, i) => ({ ...conv, id: `c${i}`, sessionId: `s-c${i}` }))}
      currentSessionId="none" onBack={vi.fn()} onSelect={vi.fn()} onDelete={vi.fn(async () => {})} onNewChat={vi.fn()}
    />,
  )

  test('says that only the newest 200 are listed', () => {
    renderList(200)
    expect(screen.getByRole('note')).toHaveTextContent('The newest 200 sessions are listed.')
  })

  test('a shorter list says nothing of the kind', () => {
    renderList(12)
    expect(screen.queryByRole('note')).toBeNull()
  })
})
