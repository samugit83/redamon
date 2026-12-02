import { useState, useRef, useMemo, useSyncExternalStore } from 'react'
import { useStreamBuffer } from '@/lib/streamBuffer'
import type { ChatItem, Message, FileDownloadItem, FireteamItem, LatsSearchItem } from '../types'
import type { ThinkingItem, ToolExecutionItem, PlanWaveItem, DeepThinkItem, BoardFindingItem } from '../AgentTimeline'
import type { TodoItem } from '@/lib/websocket-types'
import type { Phase } from '../types'

export type TimelineGroupItem =
  ThinkingItem | ToolExecutionItem | PlanWaveItem | DeepThinkItem | FireteamItem | LatsSearchItem | BoardFindingItem

export type GroupedChatItem = {
  type: 'message' | 'timeline' | 'file_download'
  content: Message | TimelineGroupItem[] | FileDownloadItem
  /** Stable across renders while the group stays where it is (its first item's id). */
  key: string
}

/**
 * The timeline's writes that do not copy it (DRAWER-4), for the socket's events. `setChatItems`
 * stays for the rare whole-timeline changes (a restore, settling every running card), at O(n).
 */
export interface ChatTimeline {
  /** Adds an event's new card or message after the newest item. */
  append: (item: ChatItem) => void
  /**
   * Replaces the newest item `match` accepts with `update(item)` (the same item for "no change"),
   * scanning from the newest end, so a chunk touches one card. When no item matches, appends what
   * `orAppend` returns, if anything. Returns whether an item matched.
   */
  update: (
    match: (item: ChatItem) => boolean,
    update: (item: ChatItem) => ChatItem,
    orAppend?: () => ChatItem | null,
  ) => boolean
}

/** What the writes below need of the timeline's store: a StreamBuffer, or a StreamRing in a test. */
export interface ChatTimelineStore {
  push(item: ChatItem): void
  pushMany(items: readonly ChatItem[]): void
  updateLatest(update: (item: ChatItem) => ChatItem, match?: (item: ChatItem) => boolean): boolean
  transform(fn: (items: ChatItem[]) => readonly ChatItem[]): boolean
  rebuild(fn: (items: ChatItem[]) => readonly ChatItem[]): unknown
  clear(): void
}

/**
 * Rewrites the whole timeline, the items past the cap included: fn gets every kept item, oldest
 * first, and its answer is the timeline. For a resync that folds the stored timeline back in.
 */
export type RebuildChatItems = (fn: (items: ChatItem[]) => ChatItem[]) => void

/** The timeline's writes over its store; useChatState holds the drawer's. */
export function chatTimelineWrites(store: ChatTimelineStore): {
  setChatItems: React.Dispatch<React.SetStateAction<ChatItem[]>>
  rebuildChatItems: RebuildChatItems
  timeline: ChatTimeline
} {
  return {
    // A list replaces the whole timeline (a restore, a new chat, a session switch): the previous
    // session's items, the ones past the cap included, are released at once. A function rewrites
    // the live window only: what it returns past the cap goes to the earlier store.
    setChatItems: (next) => {
      if (typeof next === 'function') {
        store.transform(next)
        return
      }
      store.clear()
      store.pushMany(next)
    },
    rebuildChatItems: (fn) => { store.rebuild(fn) },
    timeline: {
      append: (item) => store.push(item),
      update: (match, update, orAppend) => {
        let matched = false
        store.updateLatest(update, (item) => {
          if (!match(item)) return false
          matched = true
          return true
        })
        if (!matched && orAppend) {
          const item = orAppend()
          if (item) store.push(item)
        }
        return matched
      },
    },
  }
}

/** The session's LLM usage. */
export interface TokenTotals {
  input: number
  output: number
}

/**
 * An item's share of the session's tokens, [input, output]: a root thought carries its turn's
 * delta, a Fireteam member its run's cumulative totals, so summing both gives the session total.
 */
export function chatItemTokens(item: ChatItem): [number, number] {
  if (item.type === 'thinking') return [item.input_tokens ?? 0, item.output_tokens ?? 0]
  if (item.type !== 'fireteam') return [0, 0]
  let input = 0
  let output = 0
  for (const m of item.members) {
    input += m.input_tokens_used ?? 0
    output += m.output_tokens_used ?? 0
  }
  return [input, output]
}

/** `items`' tokens plus `evicted` (the stream buffer's evictedTally of chatItemTokens): the cap changes nothing. */
export function chatTokenTotals(items: readonly ChatItem[], evicted: readonly number[]): TokenTotals {
  let input = evicted[0] ?? 0
  let output = evicted[1] ?? 0
  for (const item of items) {
    const [i, o] = chatItemTokens(item)
    input += i
    output += o
  }
  return { input, output }
}

function isTimelineItem(item: ChatItem): item is TimelineGroupItem {
  return item.type === 'thinking'
    || item.type === 'tool_execution'
    || item.type === 'plan_wave'
    || item.type === 'deep_think'
    || item.type === 'fireteam'
    || item.type === 'lats_search'
    // In the timeline, beside the step that found it, never splitting it in two.
    || item.type === 'board_finding'
}

// The last entry built for an item (a message, a file card, a group's first item). Items are never
// changed in place, so an entry whose items are all the same objects is the same entry.
const builtEntries = new WeakMap<ChatItem, GroupedChatItem>()

function standalone(item: Message | FileDownloadItem, type: 'message' | 'file_download'): GroupedChatItem {
  const prev = builtEntries.get(item)
  if (prev && prev.type === type) return prev
  const built: GroupedChatItem = { type, content: item, key: item.id }
  builtEntries.set(item, built)
  return built
}

/**
 * Messages and file cards stand alone; the timeline items between two of them form one group.
 * A group that holds the same items as last time is the same object, so a memoized view of it
 * skips the frame: on a streaming update only the group holding the changed item is new.
 */
export function groupChatItems(items: readonly ChatItem[]): GroupedChatItem[] {
  const result: GroupedChatItem[] = []
  let group: TimelineGroupItem[] = []

  const closeGroup = () => {
    if (group.length === 0) return
    const prev = builtEntries.get(group[0])
    const prevItems = prev?.type === 'timeline' ? prev.content as TimelineGroupItem[] : null
    if (prev && prevItems && prevItems.length === group.length && prevItems.every((it, i) => it === group[i])) {
      result.push(prev)
    } else {
      const built: GroupedChatItem = { type: 'timeline', content: group, key: `timeline-${group[0].id}` }
      builtEntries.set(group[0], built)
      result.push(built)
    }
    group = []
  }

  for (const item of items) {
    if ('role' in item) {
      closeGroup()
      result.push(standalone(item as Message, 'message'))
    } else if (item.type === 'file_download') {
      closeGroup()
      result.push(standalone(item as FileDownloadItem, 'file_download'))
    } else if (isTimelineItem(item)) {
      group.push(item)
    }
  }
  closeGroup()
  return result
}

export function useChatState({ paused = false }: { paused?: boolean } = {}) {
  // DRAWER-4: the timeline is a stream buffer. An event's card is one push or one in-place update,
  // the drawer renders it once per animation frame at most, and a closed drawer (`paused`) renders
  // nothing until it opens again.
  // The tally keeps the session's token total whole once its thoughts leave the window.
  const timeline = useStreamBuffer<ChatItem>({ paused, tally: chatItemTokens })
  const chatItems = timeline.items
  const { buffer, earlierCount, droppedCount, evictedTally, loadEarlier } = timeline
  // Bumped by every replace (a restore, a new chat): the chat then shows the newest items first.
  const generation = useSyncExternalStore(buffer.subscribe, () => buffer.getSnapshot().generation, () => buffer.getSnapshot().generation)
  const history = useMemo(
    () => ({ generation, earlierCount, droppedCount, evictedTally, loadEarlier }),
    [generation, earlierCount, droppedCount, evictedTally, loadEarlier],
  )
  const { setChatItems, rebuildChatItems, timeline: timelineWrites } = useMemo(() => chatTimelineWrites(timeline.buffer), [timeline.buffer])

  const [inputValue, setInputValue] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [isStopped, setIsStopped] = useState(false)
  const [isStopping, setIsStopping] = useState(false)
  const [currentPhase, setCurrentPhase] = useState<Phase>('informational')
  const [attackPathType, setAttackPathType] = useState<string>('')
  const [iterationCount, setIterationCount] = useState(0)
  const [todoList, setTodoList] = useState<TodoItem[]>([])

  const isRestoringConversation = useRef(false)
  const itemIdCounter = useRef(0)

  const groupedChatItems = useMemo(() => groupChatItems(chatItems), [chatItems])
  const tokenTotals = useMemo(() => chatTokenTotals(chatItems, evictedTally), [chatItems, evictedTally])

  function resetChatState() {
    setChatItems([])
    setCurrentPhase('informational')
    setAttackPathType('')
    setIterationCount(0)
    setTodoList([])
    setIsStopped(false)
    setIsLoading(false)
    setInputValue('')
  }

  return {
    chatItems,
    setChatItems,
    rebuildChatItems,
    timeline: timelineWrites,
    /** What surrounds chatItems in the buffer: the replace count and the items past the cap. */
    history,
    /** The session's tokens, those of items past the cap included. */
    tokenTotals,
    earlierCount,
    droppedCount,
    loadEarlier,
    inputValue,
    setInputValue,
    isLoading,
    setIsLoading,
    isStopped,
    setIsStopped,
    isStopping,
    setIsStopping,
    currentPhase,
    setCurrentPhase,
    attackPathType,
    setAttackPathType,
    iterationCount,
    setIterationCount,
    todoList,
    setTodoList,
    isRestoringConversation,
    itemIdCounter,
    groupedChatItems,
    resetChatState,
  }
}
