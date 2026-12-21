import type { ReactNode } from 'react'
import type {
  ThinkingItem,
  ToolExecutionItem,
  PlanWaveItem,
  DeepThinkItem,
  TimelineItem,
  FireteamItem,
  FireteamMemberPanel,
  FireteamMemberStatus,
  LatsSearchItem,
  BoardFindingItem,
} from './AgentTimeline'

// Re-export AgentTimeline types so consumers only need one import path
export type {
  ThinkingItem,
  ToolExecutionItem,
  PlanWaveItem,
  DeepThinkItem,
  TimelineItem,
  FireteamItem,
  FireteamMemberPanel,
  FireteamMemberStatus,
  LatsSearchItem,
  BoardFindingItem,
}

export type Phase = 'informational' | 'exploitation' | 'post_exploitation'

export interface Message {
  type: 'message'
  id: string
  role: 'user' | 'assistant'
  content: string
  toolUsed?: string | null
  toolOutput?: string | null
  error?: string | null
  phase?: Phase
  timestamp: Date
  isGuidance?: boolean
  isReport?: boolean
  responseTier?: 'conversational' | 'summary' | 'full_report'
}

export interface FileDownloadItem {
  type: 'file_download'
  id: string
  timestamp: Date
  filepath: string
  filename: string
  description: string
  source: string
  projectId?: string
}

export type ChatItem =
  | Message
  | ThinkingItem
  | ToolExecutionItem
  | PlanWaveItem
  | FileDownloadItem
  | DeepThinkItem
  | FireteamItem
  | LatsSearchItem
  | BoardFindingItem

export interface AIAssistantDrawerProps {
  isOpen: boolean
  onClose: () => void
  userId: string
  projectId: string
  sessionId: string
  onResetSession?: () => string
  onSwitchSession?: (sessionId: string) => void
  /**
   * The project's agent model: what a new chat starts on, and the model of a chat from before chats
   * kept their own. The drawer shows and changes the open chat's own model (useChatModel).
   */
  modelName?: string
  toolPhaseMap?: Record<string, string[]>
  stealthMode?: boolean
  onToggleStealth?: (newValue: boolean) => void
  onRefetchGraph?: () => void
  isOtherChainsHidden?: boolean
  onToggleOtherChains?: () => void
  hasOtherChains?: boolean
  requireToolConfirmation?: boolean
  graphViewCypher?: string
  onOpenFileSystem?: () => void
  // A node-scoped first message to send once a fresh session connects. The
  // `token` changes per request so re-selecting the same node re-fires.
  pendingNodeQuery?: PendingNodeQuery | null
  onPendingNodeQueryConsumed?: () => void
  // A chat to open from elsewhere ("Open chat" on an agent finding, a ?chat= link).
  // The `token` changes per request, so asking for the same chat again re-fires.
  pendingChatOpen?: PendingChatOpen | null
  onPendingChatOpenConsumed?: () => void
  /**
   * `tab`: the agent's full-screen tab (/graph/agent). The drawer fills its pane and draws its header
   * in `headerSlot`; it has no close or expand button, and `onOpenFileSystem` shows or hides the
   * Workspace pane (`isWorkspaceShown`).
   */
  variant?: 'drawer' | 'tab'
  headerSlot?: HTMLElement | null
  isWorkspaceShown?: boolean
  /** Drawn after the header's actions (the tab's theme switch). */
  headerExtra?: ReactNode
  /**
   * False: the first mount opens a new chat (or `pendingChatOpen`), never the project's last session.
   * A full-screen tab is one chat, the one its link names.
   */
  restoreAtMount?: boolean
}

export interface PendingChatOpen {
  token: number
  sessionId: string
}

export interface PendingNodeQuery {
  token: number
  nodeLabel: string
  context: string
  request: string
}
