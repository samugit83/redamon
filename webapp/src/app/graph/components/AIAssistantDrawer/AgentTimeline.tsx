/**
 * Agent Timeline Component
 *
 * Beautiful, interactive timeline showing agent's thinking process and tool executions.
 * Inspired by Claude Code's execution timeline UI.
 */

'use client'

import { memo, useCallback, useState } from 'react'
import styles from './AgentTimeline.module.css'
import { ThinkingCard } from './ThinkingCard'
import { ToolExecutionCard } from './ToolExecutionCard'
import { PlanWaveCard } from './PlanWaveCard'
import { DeepThinkCard } from './DeepThinkCard'
import { LatsSearchCard } from './LatsSearchCard'
import { BoardFindingTag } from './BoardFindingTag'
import type { LatsTreeSnapshot } from '@/lib/websocket-types'
import { FireteamCard } from './FireteamCard'
import type { TodoItem } from '@/lib/websocket-types'

export interface ThinkingItem {
  type: 'thinking'
  id: string
  timestamp: Date
  thought: string
  reasoning: string
  action: string
  tool_name?: string
  tool_args?: Record<string, unknown>
  phase_transition?: Record<string, unknown>
  user_question?: Record<string, unknown>
  updated_todo_list: TodoItem[]
  input_tokens?: number
  output_tokens?: number
  // Live agent-status KPIs carried on each think turn (Todos-bar chips).
  productivity_score?: number | null
  productivity_tier?: string | null
  stall?: number | null
  /** Agent in the Loop: the MCP token that supplied this decision (display fields only). */
  answeredBy?: { token_prefix?: string; token_name?: string } | null
}

export interface ToolExecutionItem {
  type: 'tool_execution'
  id: string
  timestamp: Date
  tool_name: string
  tool_args: Record<string, unknown>
  status: 'running' | 'success' | 'error' | 'pending_approval'
  output_chunks: string[]
  final_output?: string
  duration?: number
  actionable_findings?: string[]
  recommended_next_steps?: string[]
  step_index?: number  // Disambiguates same-name tools within a wave
  /** Backend ExecutionStep id; pairs this card with its later events. */
  step_id?: string
  /** The tool returned (tool_finished) and the agent is analysing its output;
   *  status stays 'running' until tool_complete carries the analysis. */
  finished?: boolean
  finishedSuccess?: boolean
  /** The run ended (stop, crash, lost events) before this tool returned. */
  interrupted?: boolean
  /** The person clicked Allow: status stays 'pending_approval' until tool_start,
   *  which can take seconds, so the card shows the click was taken meanwhile. */
  approving?: boolean
}

export interface PlanWaveItem {
  type: 'plan_wave'
  id: string
  timestamp: Date
  wave_id: string
  plan_rationale: string
  tool_count: number
  tools: ToolExecutionItem[]
  status: 'running' | 'success' | 'partial' | 'error' | 'pending_approval'
  interpretation?: string
  actionable_findings?: string[]
  recommended_next_steps?: string[]
  // Set when this pending-approval wave was created from a fireteam member's
  // escalated tool/plan. On approve, the backend does NOT continue this wave
  // (it redeploys a single-member fireteam instead) - so the UI must drop
  // this stale card rather than wait for plan/tool events that will never
  // arrive. See FIRETEAM.md §7.3.
  isFireteamEscalation?: boolean
  /** The person clicked Allow and plan_start has not come yet. Only the wave is
   *  marked: tool_start pairs its nested tools by their 'pending_approval' status. */
  approving?: boolean
}

export interface DeepThinkItem {
  type: 'deep_think'
  id: string
  timestamp: Date
  trigger_reason: string
  analysis: string
  iteration: number
  phase: string
}

// ---------------------------------------------------------------------------
// Fireteam (multi-agent) UI state
// ---------------------------------------------------------------------------

export type FireteamMemberStatus =
  | 'running'
  | 'success'
  | 'partial'
  | 'timeout'
  | 'needs_confirmation'
  | 'cancelled'
  | 'error'

export interface FireteamMemberPanel {
  member_id: string
  name: string
  task: string
  skills: string[]
  status: FireteamMemberStatus
  started_at: Date
  completed_at?: Date
  // Tool events scoped to this member (reuses existing ToolExecutionItem).
  tools: ToolExecutionItem[]
  // Nested plan waves (plan_tools fanned out inside the member).
  planWaves: PlanWaveItem[]
  iterations_used: number
  tokens_used: number
  input_tokens_used: number
  output_tokens_used: number
  findings_count: number
  completion_reason?: string
  error_message?: string
  // Latest thinking snippet from FIRETEAM_THINKING events. Shown as a subtle
  // italic line under the member header so operators know the member is
  // actively reasoning between tool calls.
  latest_thought?: string
  // Live sub-step counter fed by FIRETEAM_THINKING events. `iterations_used`
  // only lands at member_completed, so we use this to show "sub-step 3/25"
  // while the member is still running.
  latest_iteration?: number
  // Max iterations (sub-steps) the member is allowed. Populated from the
  // FireteamMemberInfo payload at fireteam_deployed time.
  max_iterations?: number
}

export interface FireteamItem {
  type: 'fireteam'
  id: string              // equals fireteam_id
  fireteam_id: string
  iteration: number
  plan_rationale: string
  timestamp: Date
  started_at: Date
  completed_at?: Date
  status: 'running' | 'completed' | 'timeout' | 'cancelled' | 'failed'
  members: FireteamMemberPanel[]
  status_counts?: Record<string, number>
  wall_clock_seconds?: number
}

// ---------------------------------------------------------------------------
// LATS (exploit-path tree search) UI state - one card that mutates in place as
// the search runs (keyed by search_id), holding the latest full-tree snapshot
// plus per-wave history for the replay scrubber.
// ---------------------------------------------------------------------------

export interface LatsSearchItem {
  type: 'lats_search'
  id: string              // equals search_id
  search_id: string
  timestamp: Date
  objective: string
  phase: string
  shadow_mode: boolean
  status: 'running' | 'complete'
  outcome?: string
  latest: LatsTreeSnapshot
  history: LatsTreeSnapshot[]
}

/** A finding of this run reached the Priority Board (BOARD_FINDING): a small tag, live only. */
export interface BoardFindingItem {
  type: 'board_finding'
  id: string
  timestamp: Date
  findingId: string
  projectId: string
  title: string
  /** This sighting's severity: on a re-sighting the finding may hold a higher one. */
  sightingSeverity: string
  created: boolean
  proven: boolean
}

export type TimelineItem =
  | ThinkingItem
  | ToolExecutionItem
  | PlanWaveItem
  | DeepThinkItem
  | FireteamItem
  | LatsSearchItem
  | BoardFindingItem

export interface AgentTimelineProps {
  items: TimelineItem[]
  isStreaming: boolean
  onItemExpand?: (itemId: string) => void
  missingApiKeys?: Set<string>
  onAddApiKey?: (toolId: string) => void
  onToolConfirmation?: (itemId: string, decision: 'approve' | 'reject') => void
  /** Cancel a single running tool card. Receives the tool's item.id. */
  onToolStop?: (itemId: string) => void
}

/**
 * One card of a timeline group. Memoized on its item, so a streaming update re-renders the card it
 * changed and none of the others; the callbacks it gets are stable, and the per-card closures are
 * made here.
 */
const TimelineEntry = memo(function TimelineEntry({
  item, isExpanded, isLast, isLastAndStreaming, onToggle, missingApiKeys, onAddApiKey, onToolConfirmation, onToolStop,
}: {
  item: TimelineItem
  isExpanded: boolean
  isLast: boolean
  isLastAndStreaming: boolean
  onToggle: (itemId: string) => void
  missingApiKeys?: Set<string>
  onAddApiKey?: (toolId: string) => void
  onToolConfirmation?: (itemId: string, decision: 'approve' | 'reject') => void
  onToolStop?: (itemId: string) => void
}) {
  return (
    <div className={`${styles.timelineItemWrapper} ${isLastAndStreaming ? styles.streaming : ''}`}>
      {/* Timeline connector line */}
      {!isLast && <div className={styles.timelineConnector} />}

      {/* Render appropriate card based on type */}
      {item.type === 'thinking' ? (
        <ThinkingCard
          item={item}
          isExpanded={isExpanded}
          onToggleExpand={() => onToggle(item.id)}
        />
      ) : item.type === 'deep_think' ? (
        <DeepThinkCard
          item={item}
          isExpanded={isExpanded}
          onToggleExpand={() => onToggle(item.id)}
        />
      ) : item.type === 'plan_wave' ? (
        <PlanWaveCard
          item={item}
          isExpanded={isExpanded}
          onToggleExpand={() => onToggle(item.id)}
          missingApiKeys={missingApiKeys}
          onAddApiKey={onAddApiKey}
          onApprove={item.status === 'pending_approval' ? () => onToolConfirmation?.(item.id, 'approve') : undefined}
          onReject={item.status === 'pending_approval' ? () => onToolConfirmation?.(item.id, 'reject') : undefined}
          onToolStop={onToolStop}
        />
      ) : item.type === 'fireteam' ? (
        <FireteamCard
          item={item}
          missingApiKeys={missingApiKeys}
          onAddApiKey={onAddApiKey}
          onToolConfirmation={onToolConfirmation}
          onToolStop={onToolStop}
        />
      ) : item.type === 'lats_search' ? (
        <LatsSearchCard item={item} />
      ) : item.type === 'board_finding' ? (
        <BoardFindingTag item={item} />
      ) : (
        // Collapsed by default: the output renders only once the card is opened.
        <ToolExecutionCard
          item={item}
          isExpanded={isExpanded}
          onToggleExpand={() => onToggle(item.id)}
          missingApiKey={missingApiKeys?.has(item.tool_name)}
          onAddApiKey={onAddApiKey ? () => onAddApiKey(item.tool_name) : undefined}
          onApprove={item.status === 'pending_approval' ? () => onToolConfirmation?.(item.id, 'approve') : undefined}
          onReject={item.status === 'pending_approval' ? () => onToolConfirmation?.(item.id, 'reject') : undefined}
          onStop={onToolStop ? () => onToolStop(item.id) : undefined}
        />
      )}
    </div>
  )
})

/** A group of timeline cards between two messages; memoized, so a group nothing changed in skips the frame. */
export const AgentTimeline = memo(function AgentTimeline({ items, isStreaming, onItemExpand, missingApiKeys, onAddApiKey, onToolConfirmation, onToolStop }: AgentTimelineProps) {
  const [expandedItems, setExpandedItems] = useState<Set<string>>(new Set())

  const toggleExpand = useCallback((itemId: string) => {
    setExpandedItems(prev => {
      const newSet = new Set(prev)
      if (newSet.has(itemId)) {
        newSet.delete(itemId)
      } else {
        newSet.add(itemId)
      }
      return newSet
    })
    onItemExpand?.(itemId)
  }, [onItemExpand])

  if (items.length === 0) {
    return null
  }

  return (
    <div className={styles.timelineItems}>
      {items.map((item, index) => {
        const isLast = index === items.length - 1
        return (
          <TimelineEntry
            key={item.id}
            item={item}
            isExpanded={expandedItems.has(item.id)}
            isLast={isLast}
            isLastAndStreaming={isLast && isStreaming}
            onToggle={toggleExpand}
            missingApiKeys={missingApiKeys}
            onAddApiKey={onAddApiKey}
            onToolConfirmation={onToolConfirmation}
            onToolStop={onToolStop}
          />
        )
      })}
    </div>
  )
})
