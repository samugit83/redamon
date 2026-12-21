/**
 * AI Assistant Drawer - WebSocket Version
 *
 * Thin orchestrator: wires hooks together and renders sub-components.
 * All state logic lives in hooks/; all JSX sections live in sub-components.
 */

'use client'

import { useState, useRef, useEffect, useLayoutEffect, useCallback, useMemo } from 'react'
import dynamic from 'next/dynamic'
import { useQueryClient } from '@tanstack/react-query'
import type { ActiveSkill } from './hooks/useSendHandlers'
import styles from './AIAssistantDrawer.module.css'

// Hooks
import { useChatState } from './hooks/useChatState'
import { useInteractionState } from './hooks/useInteractionState'
import { useScrollBehavior } from './hooks/useScrollBehavior'
import { useAttackSkillData } from './hooks/useAttackSkillData'
import { useApiKeyModal, API_KEY_INFO } from './hooks/useApiKeyModal'
import { useModelPicker } from './hooks/useModelPicker'
import { CHAT_MODEL_SAVE_FAILED, useChatModel } from './hooks/useChatModel'
import { useSettingsModal } from './hooks/useSettingsModal'
import { useWebSocketHandler } from './hooks/useWebSocketHandler'
import { useConversationRestoration } from './hooks/useConversationRestoration'
import { useSessionChangeReset } from './hooks/useSessionChangeReset'
import { clearProjectSession } from './sessionMemory'
import { useSendHandlers } from './hooks/useSendHandlers'
import { useDownloadMarkdown } from './hooks/useDownloadMarkdown'
import { usePendingNodeQuery } from './hooks/usePendingNodeQuery'

// External hooks
import { useAgentWebSocket } from '@/hooks/useAgentWebSocket'
import { useAgentHealth } from '@/hooks/useAgentHealth'
import { invalidateAgentSessions } from '@/hooks/useActiveSessions'
import { ConnectionStatus, type ConnectedPayload } from '@/lib/websocket-types'
import { useOptionalAuth } from '@/providers/AuthProvider'
import { useOptionalProject } from '@/providers/ProjectProvider'
import { loopDisplay, stampLoopStatus, type LoopStatusView } from './hooks/loopStatus'
import { useRateLimitWait } from './hooks/rateLimitWait'
import { SANDBOX_RETRY_NOT_SENT, useSandboxStatus } from './hooks/sandboxStatus'
import { useSandboxUnavailable } from '@/hooks/useSandboxUnavailable'
import { useConversationHistoryPoll, useConversationPolicy, useConversationRunSync, useConversations, type Conversation } from '@/hooks/useConversations'
import { errorMessage } from '@/lib/apiError'
import { useProjectAccess, useRefusal } from '@/hooks/useRefusal'
import { spendsOwnCredentials } from '@/lib/readOnlyProject'
import { useNavigatorObstacle } from '@/components/navigator/obstacles'
import type { ConversationSharingControls } from './ConversationHistory'
import { ReadOnlyConversationNotice } from './ReadOnlyConversationNotice'
import { SessionElsewhereNotice } from './SessionElsewhereNotice'
import { agentTabHref } from '@/app/graph/deepLinks'
import { useChatPersistence } from '@/hooks/useChatPersistence'
import { useToast } from '@/components/ui'
import { CONVERSATION_FAILURE_TITLE, DECISION_NOT_SENT, agentVulnerabilitiesDeletedText, deleteWarningsText } from './drawerNotices'

// Sub-components
import { DrawerHeader } from './DrawerHeader'
import { PhaseIndicatorBar } from './PhaseIndicatorBar'
import { usePluginChatActions } from '@/components/plugins/usePluginChatActions'
import { OverrideReviewModal } from '@/components/plugins/review/OverrideReviewModal'
import { SkillVersionsModal } from '@/components/plugins/review/SkillVersionsModal'
import { isBuiltinSkill } from '@/lib/plugins/builtinSkills'
import { ModelPickerModal } from './ModelPickerModal'
import { ChatArea } from './ChatArea'
import { ApprovalDialog } from './ApprovalDialog'
import { QuestionDialog } from './QuestionDialog'
import { InputArea } from './InputArea'
import { ApiKeyModal } from './ApiKeyModal'
import { SkillDataNotice } from './SkillDataNotice'

// Types
import type { AIAssistantDrawerProps, Message } from './types'

// The project form's sections: loaded when a settings window opens.
const SettingsModal = dynamic(() => import('./SettingsModal').then((m) => m.SettingsModal), { ssr: false })

// Persisted drawer width (per-user via localStorage)
const WIDTH_STORAGE_KEY = 'redamon-ai-assistant-drawer-width'
const DEFAULT_WIDTH_PX = 672
const MIN_WIDTH_PX = 360
const MAX_WIDTH_PX = 1400

const NO_TICKET_PRIMED = () => {}

export function AIAssistantDrawer({
  isOpen,
  onClose,
  userId,
  projectId,
  sessionId,
  onResetSession,
  onSwitchSession,
  modelName: projectModelName,
  toolPhaseMap,
  stealthMode = false,
  onToggleStealth,
  onRefetchGraph,
  isOtherChainsHidden = false,
  onToggleOtherChains,
  hasOtherChains = false,
  requireToolConfirmation = true,
  graphViewCypher,
  onOpenFileSystem,
  pendingNodeQuery,
  onPendingNodeQueryConsumed,
  pendingChatOpen,
  onPendingChatOpenConsumed,
  variant = 'drawer',
  headerSlot,
  isWorkspaceShown = false,
  headerExtra,
  restoreAtMount = true,
}: AIAssistantDrawerProps) {
  const inTab = variant === 'tab'
  // ─── State hooks ─────────────────────────────────────────────────────────────
  const [activeSkill, setActiveSkill] = useState<ActiveSkill | null>(null)
  // Agent in the Loop: the live status of this session's run (null otherwise).
  const [loopStatus, setLoopStatus] = useState<LoopStatusView | null>(null)
  const [loopStatusSession, setLoopStatusSession] = useState(sessionId)
  if (loopStatusSession !== sessionId) {
    setLoopStatusSession(sessionId)
    setLoopStatus(null)
  }
  // Under act-as the run is driven by the impersonated user's own token.
  const effectiveUserId = useOptionalProject()?.userId ?? null
  const signedInId = useOptionalAuth()?.user?.id
  const actingAs = Boolean(effectiveUserId && signedInId && effectiveUserId !== signedInId)
  const loop = useMemo(() => loopDisplay(loopStatus, { actingAs }), [loopStatus, actingAs])
  const toast = useToast()
  const queryClient = useQueryClient()

  const {
    chatItems, setChatItems, rebuildChatItems, timeline,
    inputValue, setInputValue,
    isLoading, setIsLoading,
    isStopped, setIsStopped,
    isStopping, setIsStopping,
    currentPhase, setCurrentPhase,
    attackPathType, setAttackPathType,
    iterationCount, setIterationCount,
    todoList, setTodoList,
    isRestoringConversation,
    itemIdCounter,
    groupedChatItems,
    history: chatHistory,
    tokenTotals,
    resetChatState,
  } = useChatState({ paused: !isOpen })
  // A model call waiting for the provider's rate limit, with its countdown.
  const { setRateLimitWait, rateLimitWord } = useRateLimitWait(isLoading, sessionId)
  const isLoadingRef = useRef(isLoading)
  useLayoutEffect(() => { isLoadingRef.current = isLoading }, [isLoading])

  const {
    awaitingApproval, setAwaitingApproval,
    approvalRequest, setApprovalRequest,
    modificationText, setModificationText,
    awaitingToolConfirmation, setAwaitingToolConfirmation,
    toolConfirmationRequest, setToolConfirmationRequest,
    awaitingQuestion, setAwaitingQuestion,
    questionRequest, setQuestionRequest,
    answerText, setAnswerText,
    selectedOptions, setSelectedOptions,
    isProcessingApproval, awaitingApprovalRef,
    isProcessingQuestion, awaitingQuestionRef,
    isProcessingToolConfirmation, awaitingToolConfirmationRef,
    pendingApprovalToolId, pendingApprovalWaveId, answerUndo,
    resetInteractionState,
  } = useInteractionState()

  // The run's Kali sandbox: the "starting" line, and its modal once per run. Retry
  // goes through resendRunRef, set below once the socket can send.
  const showSandboxUnavailable = useSandboxUnavailable()
  const resendRunRef = useRef<(query: string, shown: string) => void>(() => {})
  const { sandboxWord, onSandboxStatus, noteRunStart } = useSandboxStatus({
    isLoading,
    sessionId,
    projectId,
    showUnavailable: showSandboxUnavailable,
    runEnded: () => !isLoadingRef.current && !awaitingApprovalRef.current && !awaitingQuestionRef.current && !awaitingToolConfirmationRef.current,
    resend: (query, shown) => resendRunRef.current(query, shown),
  })

  const {
    messagesEndRef, messagesContainerRef,
    shouldAutoScroll,
    scrollToBottom, checkIfAtBottom, resetScrollState,
  } = useScrollBehavior(chatItems)

  const { skillData, refetch: refetchSkillData, error: skillDataError } = useAttackSkillData(userId, projectId)

  const {
    missingApiKeys,
    apiKeysReadOnly,
    apiKeyModal,
    apiKeyValue, setApiKeyValue,
    apiKeyVisible, setApiKeyVisible,
    apiKeySaving,
    openApiKeyModal, closeApiKeyModal, saveApiKey,
    fetchApiKeyStatus,
  } = useApiKeyModal(userId)

  // Each chat keeps its own model: the picker changes this chat only, never the project's.
  const chatModel = useChatModel(projectId, sessionId, projectModelName)
  const modelName = chatModel.model
  const { pick: pickChatModel } = chatModel
  const onModelChange = useCallback((modelId: string) => {
    pickChatModel(modelId).catch((err: unknown) => toast.error(errorMessage(err, CHAT_MODEL_SAVE_FAILED), 'Model not changed'))
  }, [pickChatModel, toast])

  const {
    showModelModal, setShowModelModal,
    modelSearch, setModelSearch,
    modelsLoading, modelsError,
    filteredModels,
    handleSelectModel,
    modelSearchRef,
  } = useModelPicker(userId, onModelChange)

  const {
    showSettingsDropdown, setShowSettingsDropdown,
    settingsModal, setSettingsModal,
    projectFormData, updateProjectField,
    settingsDropdownRef,
    projectLoadError,
  } = useSettingsModal(projectId)

  // Plugin chat-session actions from the gear menu (design §6.7): the review modal (step 6.5)
  // and the core versions modal (step 6.6). The versions modal opens on the session's skill
  // (attackPathType), built-in or the person's own, so they land on the right skill.
  const [reviewChangeSetId, setReviewChangeSetId] = useState<string | null>(null)
  const [versionsFor, setVersionsFor] = useState<{ projectId: string | null; initialSkill?: string } | null>(null)
  const { run: runPluginChatAction, modals: pluginChatModals } = usePluginChatActions({
    onReviewProposal: (changeSetId) => setReviewChangeSetId(changeSetId),
    onCoreScreen: (screen, context) => {
      if (screen === 'skill.text.versions') {
        const sessionSkill = attackPathType.startsWith('user_skill:') || isBuiltinSkill(attackPathType) ? attackPathType : undefined
        setVersionsFor({ projectId: context.projectId ?? null, initialSkill: sessionSkill })
      }
    },
  })

  // ─── Conversation persistence ─────────────────────────────────────────────
  const {
    conversations,
    loading: conversationsLoading,
    error: conversationsError,
    fetchConversations,
    createConversation,
    deleteConversation,
    loadConversation,
    shareConversation,
  } = useConversations(projectId, userId, {
    // The list is polled while the history is open: its failure is shown there, not toasted every 5s.
    onError: (action, err) => {
      if (action !== 'list') toast.error(err.message, CONVERSATION_FAILURE_TITLE[action])
    },
    onDeleteWarnings: (warnings) => toast.warning(deleteWarningsText(warnings), 'Session deleted with warnings'),
    onAgentVulnerabilitiesDeleted: (result) => toast.success(agentVulnerabilitiesDeletedText(result), 'Session deleted'),
  })

  // A new chat's row is created with the model picked before its first message, if any; a chat the
  // drawer creates or opens tells useChatModel its own model, so a chat older than the list shows it.
  const { pendingFor: pendingChatModel, known: chatModelKnown } = chatModel
  const createChat = useCallback(async (sid: string): Promise<Conversation | null> => {
    const conv = await createConversation(sid, pendingChatModel(sid))
    if (conv) chatModelKnown(sid, conv.agentModel)
    return conv
  }, [createConversation, pendingChatModel, chatModelKnown])
  const loadChat = useCallback(async (id: string) => {
    const full = await loadConversation(id)
    if (full?.sessionId && full.agentModel !== undefined) chatModelKnown(full.sessionId, full.agentModel)
    return full
  }, [loadConversation, chatModelKnown])

  // ─── handleNewChat (cross-cutting - touches state from multiple hooks) ─────
  // Defined before useConversationRestoration via a stable ref pattern
  const handleNewChatRef = useRef<() => void>(() => {})
  const updateConvMetaRef = useRef<(updates: Record<string, unknown>, conversationId?: string) => Promise<void>>(async () => {})
  // The socket's primeTicket, set once the socket hook below has run.
  const primeTicketRef = useRef<(sessionId: string) => () => void>(() => NO_TICKET_PRIMED)
  const isOpenRef = useRef(isOpen)
  useLayoutEffect(() => { isOpenRef.current = isOpen }, [isOpen])
  // Whether this project's tickets spend only the person's own credentials; set once the access is read below.
  const ownCredentialsRef = useRef(false)

  // ─── Conversation restoration ──────────────────────────────────────────────
  const {
    conversationId, setConversationId,
    showHistory, setShowHistory,
    handleSelectConversation,
    resyncActiveConversation,
    handleHistoryNewChat,
    handleDeleteConversation,
    restoreForProject,
    reopenOnScreen,
    cancelRestore,
    cancelPendingRestore,
    readOnlyView,
    clearReadOnlyView,
  } = useConversationRestoration({
    loadConversation: loadChat,
    deleteConversation,
    fetchConversations,
    onSwitchSession,
    // A restore mints the socket's ticket ahead only when that session's socket will open (R#2): the
    // drawer is open, or the run keeps it open while closed. Another person's session opens read-only
    // on a fresh session of the viewer's own, so no ticket is minted for it. A mint has effects even
    // when the click is overtaken and its ticket dropped (the ticket, the sandbox warm-up, and for a
    // collaborator a `credits.used` row on the owner's project): it is made ahead only on the person's
    // own credentials, otherwise when the socket connects.
    primeTicket: useCallback((conv: Conversation) => (
      conv.access?.readOnly === true || !(isOpenRef.current || conv.agentRunning) || !ownCredentialsRef.current
        ? NO_TICKET_PRIMED
        : primeTicketRef.current(conv.sessionId)
    ), []),
    onRefetchGraph,
    projectId,
    userId,
    setChatItems,
    rebuildChatItems,
    setCurrentPhase,
    setAttackPathType,
    setIterationCount,
    setIsLoading,
    setIsStopped,
    setIsStopping,
    setTodoList,
    isRestoringConversation,
    shouldAutoScroll,
    setAwaitingApproval,
    setApprovalRequest,
    setAwaitingQuestion,
    setQuestionRequest,
    setAwaitingToolConfirmation,
    setToolConfirmationRequest,
    awaitingApprovalRef,
    awaitingQuestionRef,
    awaitingToolConfirmationRef,
    pendingApprovalToolId,
    pendingApprovalWaveId,
    setActiveSkill,
    updateConvMeta: useCallback(
      (updates: Record<string, unknown>, conversationId?: string) => updateConvMetaRef.current(updates, conversationId),
      [],
    ),
    handleNewChat: useCallback(() => handleNewChatRef.current(), []),
    notifyError: useCallback((message: string) => toast.error(message), [toast]),
    pendingChatOpen,
    onPendingChatOpenConsumed,
  })

  // The history panel's list is read while it is on screen in an open drawer: a closed drawer keeps
  // `showHistory` but reads nothing (CONV-1), nor does a hidden tab.
  useConversationHistoryPoll(projectId && userId ? projectId : null, showHistory && isOpen)

  const { saveMessage, updateConversation: updateConvMeta } = useChatPersistence(conversationId, projectId)

  // Keep ref up-to-date for useConversationRestoration
  useEffect(() => { updateConvMetaRef.current = updateConvMeta }, [updateConvMeta])

  // Now that we have setConversationId and setShowHistory, define handleNewChat
  const handleNewChat = useCallback(() => {
    cancelRestore()
    resetChatState()
    resetInteractionState()
    resetScrollState()
    clearReadOnlyView()
    setConversationId(null)
    setShowHistory(false)
    setActiveSkill(null)
    // Explicit "new chat": forget this project's saved session so a later
    // switch back starts fresh rather than reopening the abandoned chat.
    clearProjectSession(projectId)
    onResetSession?.()
  }, [cancelRestore, resetChatState, resetInteractionState, resetScrollState, clearReadOnlyView, setConversationId, setShowHistory, setActiveSkill, onResetSession, projectId])

  // ─── Conversation sharing (step 5.8): write sharing in force only ─────────
  const sessionUser = useOptionalAuth()?.user
  const sharingState = sessionUser?.sharing
  const conversationSharing = sharingState?.enabled === true && sharingState.maxLevel === 'write'
  const shareRefusal = useRefusal('agent:conversations_share', projectId || null)
  const myAccess = useProjectAccess(projectId || null)
  const ownCredentials = spendsOwnCredentials(myAccess, sessionUser?.flags?.sharing)
  useLayoutEffect(() => { ownCredentialsRef.current = ownCredentials }, [ownCredentials])
  const { managersSeeAll, setManagersSeeAll } = useConversationPolicy(projectId, conversationSharing && showHistory, (err) =>
    toast.error(err.message, 'Could not change who reads the sessions'))
  const historySharing = useMemo<ConversationSharingControls | null>(() => {
    if (!conversationSharing) return null
    return {
      canShare: shareRefusal === null,
      onShare: (id, shared) => { void shareConversation(id, shared) },
      policy: managersSeeAll === null ? null : {
        managersSeeAll,
        editable: myAccess?.level === 'owner',
        onChange: (value) => { void setManagersSeeAll(value) },
      },
    }
  }, [conversationSharing, managersSeeAll, setManagersSeeAll, shareRefusal, shareConversation, myAccess?.level])

  // Keep ref up-to-date
  useEffect(() => { handleNewChatRef.current = handleNewChat }, [handleNewChat])

  // ─── WebSocket ────────────────────────────────────────────────────────────
  const { handleWebSocketMessage } = useWebSocketHandler({
    setChatItems, timeline, setIsLoading, setIsStopped, setIsStopping,
    setCurrentPhase, setIterationCount, setAttackPathType, setTodoList,
    todoList, itemIdCounter,
    setAwaitingApproval, setApprovalRequest,
    setAwaitingQuestion, setQuestionRequest,
    setAwaitingToolConfirmation, setToolConfirmationRequest,
    awaitingApprovalRef, isProcessingApproval,
    awaitingQuestionRef, isProcessingQuestion,
    awaitingToolConfirmationRef, isProcessingToolConfirmation,
    pendingApprovalToolId, pendingApprovalWaveId, answerUndo, setAnswerText, setSelectedOptions,
    onGraphMutation: onRefetchGraph,
    onShellSessionsMayChange: useCallback(() => { void invalidateAgentSessions(queryClient) }, [queryClient]),
    setLoopStatus,
    setRateLimitWait,
    onSandboxStatus,
    sessionId,
  })

  const {
    status, isConnected, reconnectAttempt,
    error: socketError, lastClose, url: socketUrl, openElsewhere,
    sendQuery, sendGuidance, sendApproval, sendToolConfirmation,
    sendFireteamMemberConfirmation,
    sendAnswer, sendSkillInject, sendStop, sendResume, sendToolStop,
    primeTicket, reconnect,
  } = useAgentWebSocket({
    userId,
    projectId,
    sessionId,
    graphViewCypher,
    // A run keeps the socket open with the drawer closed: closing it dropped
    // every event of the run until the drawer reopened.
    enabled: isOpen || isLoading,
    runActive: isLoading,
    onMessage: handleWebSocketMessage,
    // On every (re)connect, reconcile with the server: re-read the timeline
    // (the backend flushed its persist queue first) whenever a run is or was
    // believed to be going, and take the spinner state from the server's live
    // agent_running instead of trusting events that may have been lost.
    onConnect: useCallback((payload: ConnectedPayload) => {
      setLoopStatus(stampLoopStatus(payload?.loop_state, Date.now()))
      resyncActiveConversation(sessionId, {
        agentRunning: payload?.agent_running,
        clientRunning: isLoadingRef.current,
        isRunActive: () => isLoadingRef.current,
      })
    }, [resyncActiveConversation, sessionId]),
  })

  useLayoutEffect(() => { primeTicketRef.current = primeTicket }, [primeTicket])

  // "Use here": the socket takes the session back from the other view, and the chat is read again,
  // since its messages and prompts moved on over there.
  const takeSessionHere = useCallback(() => {
    reconnect()
    void reopenOnScreen(sessionId)
  }, [reconnect, reopenOnScreen, sessionId])

  // What the socket says of this session's run (a start, an end, a phase, a reconnect's answer) is
  // written into the conversation queries: the toolbar's badge does not wait for its poll.
  useConversationRunSync(projectId, sessionId, { running: isLoading, currentPhase, iterationCount })

  // The agent's own health answer (container down vs. refusing) once the socket gave up.
  const agentHealth = useAgentHealth({ enabled: status === ConnectionStatus.FAILED })

  // Every query and every resume starts a run: the sandbox modal shows once per run.
  const sendQueryForRun = useCallback((question: string, shown?: string) => {
    noteRunStart(question, shown)
    sendQuery(question)
  }, [noteRunStart, sendQuery])
  const sendResumeForRun = useCallback(() => {
    noteRunStart()
    sendResume()
  }, [noteRunStart, sendResume])

  // ─── Send handlers ────────────────────────────────────────────────────────
  const {
    inputRef,
    handleSend,
    sendNodeContextQuery,
    handleApproval,
    handleTimelineToolConfirmation,
    handleAnswer,
    handleStop,
    handleResume,
    handleToolStop,
    handleKeyDown,
    handleInputChange,
    activateSkill,
    userResizedRef,
  } = useSendHandlers({
    inputValue, setInputValue,
    isLoading, setIsLoading, setIsStopped, setIsStopping,
    setChatItems, chatItems,
    activeSkill, setActiveSkill,
    awaitingApproval, setAwaitingApproval, approvalRequest, setApprovalRequest, modificationText, setModificationText,
    awaitingQuestion, setAwaitingQuestion, questionRequest, setQuestionRequest,
    answerText, setAnswerText, selectedOptions, setSelectedOptions,
    awaitingToolConfirmation, setAwaitingToolConfirmation, toolConfirmationRequest, setToolConfirmationRequest,
    isProcessingApproval, awaitingApprovalRef,
    isProcessingQuestion, awaitingQuestionRef,
    isProcessingToolConfirmation, awaitingToolConfirmationRef,
    pendingApprovalToolId, pendingApprovalWaveId, answerUndo,
    sendQuery: sendQueryForRun, sendGuidance, sendSkillInject, sendApproval, sendToolConfirmation,
    sendFireteamMemberConfirmation, sendAnswer, sendStop, sendResume: sendResumeForRun, sendToolStop,
    conversationId, setConversationId, projectId, userId, sessionId,
    createConversation: createChat, saveMessage, updateConvMeta, cancelPendingRestore,
  })

  // A decision made while the socket is down would be shown as sent and never
  // reach the agent; the pending request stays open until the connection is back.
  const isConnectedRef = useRef(isConnected)
  useLayoutEffect(() => { isConnectedRef.current = isConnected }, [isConnected])
  const guardedApproval = useCallback((decision: 'approve' | 'modify' | 'abort') => {
    if (!isConnectedRef.current) { toast.error(DECISION_NOT_SENT, 'Not connected'); return }
    handleApproval(decision)
  }, [handleApproval, toast])
  const guardedAnswer = useCallback(() => {
    if (!isConnectedRef.current) { toast.error(DECISION_NOT_SENT, 'Not connected'); return }
    handleAnswer()
  }, [handleAnswer, toast])
  const guardedToolConfirmation = useCallback((itemId: string, decision: 'approve' | 'reject') => {
    if (!isConnectedRef.current) { toast.error(DECISION_NOT_SENT, 'Not connected'); return }
    handleTimelineToolConfirmation(itemId, decision)
  }, [handleTimelineToolConfirmation, toast])

  // Retry from the sandbox modal: the run's query again, as a new run, under the
  // text the chat showed when the run started (a chat skill's context is sent, not shown).
  useEffect(() => {
    resendRunRef.current = (query: string, shown: string) => {
      if (!isConnectedRef.current) { toast.error(SANDBOX_RETRY_NOT_SENT, 'Not connected'); return }
      cancelPendingRestore()
      const message: Message = {
        type: 'message',
        id: `user-${Date.now()}`,
        role: 'user',
        content: shown,
        timestamp: new Date(),
      }
      setChatItems(prev => [...prev, message])
      setIsLoading(true)
      sendQueryForRun(query, shown)
    }
  }, [sendQueryForRun, setChatItems, setIsLoading, toast, cancelPendingRestore])

  // ─── Markdown download ────────────────────────────────────────────────────
  const { handleDownloadMarkdown } = useDownloadMarkdown({
    chatItems,
    history: chatHistory,
    currentPhase,
    iterationCount,
    modelName: modelName ?? '',
    todoList,
    sessionId,
  })

  // ─── Side effects ─────────────────────────────────────────────────────────
  // Fetch API key status when connected
  useEffect(() => {
    if (isConnected) fetchApiKeyStatus()
  }, [isConnected, fetchApiKeyStatus])

  // Focus input + force scroll when drawer opens
  useEffect(() => {
    if (isOpen && inputRef.current && !awaitingApproval) {
      setTimeout(() => {
        inputRef.current?.focus()
        scrollToBottom(true)
      }, 300)
    }
  }, [isOpen, awaitingApproval, scrollToBottom, inputRef])

  // Node-scoped first message ("Ask agent" in the node drawer). Declared
  // before the session-reset effect below, which clears the chat on the new
  // sessionId before the fresh socket connects and this sends.
  usePendingNodeQuery({
    pendingNodeQuery,
    isConnected,
    send: sendNodeContextQuery,
    onConsumed: onPendingNodeQueryConsumed,
    onArmed: useCallback(() => setShowHistory(false), [setShowHistory]),
  })

  // A session change no restore made ("Ask agent", a new chat) also drops any restore still reading.
  useSessionChangeReset(sessionId, isRestoringConversation, () => {
    cancelRestore()
    resetChatState()
    resetInteractionState()
    resetScrollState()
    setConversationId(null)
    setActiveSkill(null)
  })

  // Per-project session memory: the project's last-open session is restored when the drawer first
  // has a project, and again on every project switch (or a fresh chat then), so the previous
  // project's conversation never leaks in. The drawer mounts lazily (first open, or a run of the
  // viewer's going), so the restore at mount is what puts a run started before a reload back on
  // its socket. A chat or node query handed over at mount picks its own session.
  const [handedOverAtMount] = useState(() => Boolean(pendingNodeQuery || pendingChatOpen))
  const restoredProjectRef = useRef<string | null>(null)
  useEffect(() => {
    if (!projectId) return
    const prev = restoredProjectRef.current
    restoredProjectRef.current = projectId
    if (prev === projectId) return
    if (prev === null) {
      if (!handedOverAtMount && restoreAtMount) void restoreForProject({ atMount: true })
      return
    }
    void restoreForProject()
  }, [projectId, restoreForProject, handedOverAtMount, restoreAtMount])

  // The full-screen tab of the chat on screen when it is one of the person's own (a new chat, or
  // another person's read-only session, opens a new chat there); each history row has its own.
  const expandHref = !inTab && projectId
    ? agentTabHref(projectId, conversationId && !readOnlyView ? sessionId : null)
    : null
  const historyTabHref = useCallback(
    (conv: Conversation) => (projectId ? agentTabHref(projectId, conv.sessionId) : null),
    [projectId],
  )

  // ─── Drawer width (persisted per-user, drag handle on left edge) ───────────
  const [drawerWidth, setDrawerWidth] = useState<number>(() => {
    if (typeof window === 'undefined') return DEFAULT_WIDTH_PX
    const raw = window.localStorage.getItem(WIDTH_STORAGE_KEY)
    if (!raw) return DEFAULT_WIDTH_PX
    const n = parseInt(raw, 10)
    if (!Number.isFinite(n)) return DEFAULT_WIDTH_PX
    return Math.min(Math.max(n, MIN_WIDTH_PX), MAX_WIDTH_PX)
  })
  const [isResizing, setIsResizing] = useState(false)
  const lastWidthRef = useRef<number>(drawerWidth)
  // AI Navigator never covers this drawer's input while it is open (components/navigator/obstacles.ts).
  const navigatorObstacleRef = useRef<HTMLDivElement>(null)
  useNavigatorObstacle(navigatorObstacleRef, isOpen)

  const handleResizeStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault()
    setIsResizing(true)
  }, [])

  useEffect(() => {
    if (!isResizing) return
    const handleMouseMove = (e: MouseEvent) => {
      const raw = window.innerWidth - e.clientX
      const clamped = Math.min(Math.max(raw, MIN_WIDTH_PX), MAX_WIDTH_PX)
      lastWidthRef.current = clamped
      setDrawerWidth(clamped)
    }
    const handleMouseUp = () => {
      setIsResizing(false)
      try {
        window.localStorage.setItem(WIDTH_STORAGE_KEY, String(Math.round(lastWidthRef.current)))
      } catch {
        // localStorage unavailable - width still applies for the session.
      }
    }
    document.addEventListener('mousemove', handleMouseMove)
    document.addEventListener('mouseup', handleMouseUp)
    const prevUserSelect = document.body.style.userSelect
    const prevCursor = document.body.style.cursor
    document.body.style.userSelect = 'none'
    document.body.style.cursor = 'col-resize'
    return () => {
      document.removeEventListener('mousemove', handleMouseMove)
      document.removeEventListener('mouseup', handleMouseUp)
      document.body.style.userSelect = prevUserSelect
      document.body.style.cursor = prevCursor
    }
  }, [isResizing])

  // ─── Render ───────────────────────────────────────────────────────────────
  return (
    <div
      ref={navigatorObstacleRef}
      className={inTab ? styles.pane : `${styles.drawer} ${isOpen ? styles.drawerOpen : ''} ${isResizing ? styles.drawerResizing : ''}`}
      style={inTab ? undefined : { width: `${drawerWidth}px` }}
      aria-hidden={inTab ? undefined : !isOpen}
    >
      {isOpen && !inTab && (
        <div
          className={styles.resizeHandle}
          onMouseDown={handleResizeStart}
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize drawer"
        />
      )}
      <DrawerHeader
        status={status}
        reconnectAttempt={reconnectAttempt}
        sessionId={sessionId}
        requireToolConfirmation={requireToolConfirmation}
        hasOtherChains={hasOtherChains}
        isOtherChainsHidden={isOtherChainsHidden}
        onToggleOtherChains={onToggleOtherChains}
        showHistory={showHistory}
        setShowHistory={setShowHistory}
        handleNewChat={handleNewChat}
        handleDownloadMarkdown={handleDownloadMarkdown}
        chatItems={chatItems}
        tokenTotals={tokenTotals}
        onClose={onClose}
        onOpenFileSystem={onOpenFileSystem}
        conversations={conversations}
        conversationsLoading={conversationsLoading}
        handleSelectConversation={handleSelectConversation}
        handleDeleteConversation={handleDeleteConversation}
        handleHistoryNewChat={handleHistoryNewChat}
        connectionError={socketError?.message ?? null}
        lastClose={lastClose}
        socketUrl={socketUrl}
        agentHealthError={agentHealth.status === 'offline' ? agentHealth.error : null}
        conversationsError={conversationsError}
        historySharing={historySharing}
        variant={variant}
        headerSlot={headerSlot}
        workspaceShown={isWorkspaceShown}
        headerExtra={headerExtra}
        expandHref={expandHref}
        historyTabHref={historyTabHref}
        openElsewhere={openElsewhere}
      />

      <PhaseIndicatorBar
        currentPhase={currentPhase}
        toolPhaseMap={toolPhaseMap}
        attackPathType={attackPathType}
        skillData={skillData}
        iterationCount={iterationCount}
        stealthMode={stealthMode}
        onToggleStealth={onToggleStealth}
        settingsDropdownRef={settingsDropdownRef}
        showSettingsDropdown={showSettingsDropdown}
        setShowSettingsDropdown={setShowSettingsDropdown}
        setSettingsModal={setSettingsModal}
        modelName={modelName}
        setShowModelModal={setShowModelModal}
        projectId={projectId}
        sessionId={sessionId}
        conversationId={conversationId}
        onRunPluginAction={runPluginChatAction}
      />

      <SkillDataNotice error={skillDataError} />

      {pluginChatModals}

      {reviewChangeSetId && (
        <OverrideReviewModal
          changeSetId={reviewChangeSetId}
          scopeOwnerId={userId}
          projectId={projectId}
          onClose={() => setReviewChangeSetId(null)}
          onDecided={(outcome) => {
            setReviewChangeSetId(null)
            if (outcome === 'saved') refetchSkillData()
          }}
        />
      )}

      {versionsFor && (
        <SkillVersionsModal
          projectId={versionsFor.projectId}
          initialSkill={versionsFor.initialSkill}
          scopeOwnerId={userId}
          onClose={() => setVersionsFor(null)}
          onOpenReview={(changeSetId) => { setVersionsFor(null); setReviewChangeSetId(changeSetId) }}
          onReviewAgain={(changeSetId) => { setVersionsFor(null); setReviewChangeSetId(changeSetId) }}
        />
      )}

      {settingsModal && (
        <SettingsModal
          settingsModal={settingsModal}
          setSettingsModal={setSettingsModal}
          projectFormData={projectFormData}
          updateProjectField={updateProjectField}
          projectId={projectId}
          loadError={projectLoadError}
        />
      )}

      <ModelPickerModal
        showModelModal={showModelModal}
        setShowModelModal={setShowModelModal}
        modelSearch={modelSearch}
        setModelSearch={setModelSearch}
        modelSearchRef={modelSearchRef}
        modelsLoading={modelsLoading}
        modelsError={modelsError}
        filteredModels={filteredModels}
        modelName={modelName}
        handleSelectModel={handleSelectModel}
      />

      <ChatArea
        messagesContainerRef={messagesContainerRef}
        messagesEndRef={messagesEndRef}
        checkIfAtBottom={checkIfAtBottom}
        chatItems={chatItems}
        groupedChatItems={groupedChatItems}
        history={chatHistory}
        isLoading={isLoading}
        todoList={todoList}
        isConnected={isConnected}
        setInputValue={setInputValue}
        missingApiKeys={missingApiKeys}
        openApiKeyModal={apiKeysReadOnly ? undefined : openApiKeyModal}
        handleTimelineToolConfirmation={guardedToolConfirmation}
        handleToolStop={handleToolStop}
        loop={loop}
        rateLimitWord={rateLimitWord}
        sandboxWord={sandboxWord}
      />

      <ApprovalDialog
        awaitingApproval={awaitingApproval}
        approvalRequest={approvalRequest}
        modificationText={modificationText}
        isLoading={isLoading}
        isConnected={isConnected}
        setModificationText={setModificationText}
        handleApproval={guardedApproval}
      />

      <QuestionDialog
        awaitingQuestion={awaitingQuestion}
        questionRequest={questionRequest}
        answerText={answerText}
        selectedOptions={selectedOptions}
        isLoading={isLoading}
        setAnswerText={setAnswerText}
        setSelectedOptions={setSelectedOptions}
        handleAnswer={guardedAnswer}
        isConnected={isConnected}
      />

      {readOnlyView ? (
        <ReadOnlyConversationNotice view={readOnlyView} onNewChat={handleNewChat} />
      ) : openElsewhere ? (
        <SessionElsewhereNotice onUseHere={takeSessionHere} />
      ) : (
        <InputArea
          inputRef={inputRef}
          inputValue={inputValue}
          handleInputChange={handleInputChange}
          handleKeyDown={handleKeyDown}
          handleSend={handleSend}
          handleStop={handleStop}
          handleResume={handleResume}
          isConnected={isConnected}
          isLoading={isLoading}
          isStopped={isStopped}
          isStopping={isStopping}
          awaitingApproval={awaitingApproval}
          awaitingQuestion={awaitingQuestion}
          awaitingToolConfirmation={awaitingToolConfirmation}
          userId={userId}
          setInputValue={setInputValue}
          activeSkill={activeSkill}
          setActiveSkill={setActiveSkill}
          onSkillActivate={activateSkill}
          userResizedRef={userResizedRef}
        />
      )}

      <ApiKeyModal
        apiKeyModal={apiKeyModal}
        apiKeyInfo={API_KEY_INFO}
        apiKeyValue={apiKeyValue}
        apiKeyVisible={apiKeyVisible}
        apiKeySaving={apiKeySaving}
        setApiKeyValue={setApiKeyValue}
        setApiKeyVisible={setApiKeyVisible}
        closeApiKeyModal={closeApiKeyModal}
        saveApiKey={saveApiKey}
      />
    </div>
  )
}
