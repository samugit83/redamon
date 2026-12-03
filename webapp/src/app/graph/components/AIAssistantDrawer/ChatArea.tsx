'use client'

import React, { memo, useState, useCallback, useEffect, useLayoutEffect, useMemo, useRef } from 'react'
import { Bot, User, AlertCircle, Copy, Check } from 'lucide-react'
import ReactMarkdown, { type Components } from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { CodeHighlighter } from './CodeHighlighter'
import { AgentTimeline } from './AgentTimeline'
import { FileDownloadCard } from './FileDownloadCard'
import { TodoListWidget } from './TodoListWidget'
import { AgentStatusChips } from './AgentStatusChips'
import { deriveAgentStatus, hasAgentStatus } from './agentStatus'
import { SuggestionPanels } from './SuggestionPanels'
import { LoadingIndicator } from './LoadingIndicator'
import { extractTextFromChildren } from './phaseConfig'
import { parseNodeContextQuery } from '@/lib/agentQueryEnvelope'
import { copyText } from '@/lib/copyText'
import type { ChatItem, Message, FileDownloadItem } from './types'
import { groupChatItems, type GroupedChatItem, type TimelineGroupItem } from './hooks/useChatState'
import styles from './AIAssistantDrawer.module.css'
import type { TodoItem } from '@/lib/websocket-types'
import { LOOP_SETTINGS_URL, LOOP_WIKI_URL, type LoopDisplay } from './hooks/loopStatus'

/** The production groups carry a key; a caller that builds its own may leave it out. */
type GroupedItem = Omit<GroupedChatItem, 'key'> & { key?: string }

/** How many of the newest items a restored timeline shows first, and how many more each step adds. */
export const FIRST_ITEMS_SHOWN = 30
export const MORE_ITEMS_STEP = 30
/**
 * How many items appends may grow the window to; past it its top follows the newest item, so a
 * long live run renders, and reads from the earlier store, no more than this or what the person
 * loaded with "Show earlier messages".
 */
export const MAX_ITEMS_SHOWN = 300

/** The timeline's buffer around the items on screen (useChatState); absent, there is nothing before them. */
export interface ChatHistory {
  /** Changes when the timeline is replaced (a restore, a new chat), never on an append. */
  generation: number
  /** Items before chatItems[0] still kept, readable with loadEarlier. */
  earlierCount: number
  /** Items before those, no longer kept. */
  droppedCount: number
  loadEarlier: (n: number) => ChatItem[]
}

interface ChatAreaProps {
  messagesContainerRef: React.RefObject<HTMLDivElement | null>
  messagesEndRef: React.RefObject<HTMLDivElement | null>
  checkIfAtBottom: () => boolean
  chatItems: readonly ChatItem[]
  groupedChatItems: readonly GroupedItem[]
  history?: ChatHistory
  isLoading: boolean
  todoList: TodoItem[]
  /** A fixed status word in place of the rotating one. */
  statusWord?: string
  isConnected: boolean
  setInputValue: (v: string) => void
  missingApiKeys: Set<string>
  /** Absent when the keys are the project owner's (a collaborator's drawer): nothing to add. */
  openApiKeyModal?: (toolId: string) => void
  handleTimelineToolConfirmation: (itemId: string, decision: 'approve' | 'reject') => void
  /** Cancel a single running tool card. Receives the tool's item.id. */
  handleToolStop?: (itemId: string) => void
  /** Agent in the Loop: the status word, the chip and the notices of a loop run. */
  loop?: LoopDisplay
  /** A model call waiting for the provider's rate limit, with its countdown. */
  rateLimitWord?: string | null
  /** The run's Kali sandbox is starting (hooks/sandboxStatus.ts). */
  sandboxWord?: string | null
}

// ─── Markdown, memoized per message (DRAWER-2, S-4) ─────────────────────────
// Module-level plugins and renderers, so a message's Markdown is parsed again only when its text
// changes. The copy buttons hold their own "copied" state: a click re-renders one button, not every
// message.

const REMARK_PLUGINS = [remarkGfm]

function useCopied(): [boolean, (text: string) => void] {
  const [copied, setCopied] = useState(false)
  const copy = useCallback((text: string) => {
    copyText(text).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
  }, [])
  return [copied, copy]
}

function CodeBlock({ language, code, className, children, codeProps }: {
  language: string
  code: string
  className?: string
  children: React.ReactNode
  codeProps: Record<string, unknown>
}) {
  const [copied, copy] = useCopied()
  return (
    <div className={styles.codeBlockWrapper}>
      <button
        className={`${styles.codeBlockCopyButton} ${copied ? styles.codeBlockCopyButtonCopied : ''}`}
        onClick={() => copy(code)}
        title="Copy code"
      >
        {copied ? <Check size={11} /> : <Copy size={11} />}
      </button>
      {language ? (
        <CodeHighlighter language={language} code={code} />
      ) : (
        <pre><code className={className} {...codeProps}>{children}</code></pre>
      )}
    </div>
  )
}

function CopyableCell({ text, children, cellProps }: { text: string; children: React.ReactNode; cellProps: Record<string, unknown> }) {
  const [copied, copy] = useCopied()
  return (
    <td {...cellProps}>
      <span className={styles.tableCellContent}>
        {children}
        <button
          className={`${styles.tableCellCopyButton} ${copied ? styles.tableCellCopyButtonCopied : ''}`}
          onClick={() => copy(text)}
          title="Copy value"
        >
          {copied ? <Check size={10} /> : <Copy size={10} />}
        </button>
      </span>
    </td>
  )
}

const MD_COMPONENTS: Components = {
  code({ className, children, ...props }) {
    const match = /language-(\w+)/.exec(className || '')
    const isInline = !className
    if (!isInline) {
      return (
        <CodeBlock language={match ? match[1] : ''} code={String(children).replace(/\n$/, '')} className={className} codeProps={props}>
          {children}
        </CodeBlock>
      )
    }
    return <code className={className} {...props}>{children}</code>
  },
  td({ children, ...props }) {
    const text = extractTextFromChildren(children)
    if (!text || text.length < 3) return <td {...props}>{children}</td>
    return <CopyableCell text={text} cellProps={props}>{children}</CopyableCell>
  },
}

const MessageMarkdown = memo(function MessageMarkdown({ content }: { content: string }) {
  return <ReactMarkdown remarkPlugins={REMARK_PLUGINS} components={MD_COMPONENTS}>{content}</ReactMarkdown>
})

const PlainMarkdown = memo(function PlainMarkdown({ content }: { content: string }) {
  return <ReactMarkdown remarkPlugins={REMARK_PLUGINS}>{content}</ReactMarkdown>
})

const MessageItem = memo(function MessageItem({ item }: { item: Message }) {
  const [copied, copy] = useCopied()
  // A node-scoped first message carries the whole node context inline. Show
  // the operator's actual request as the bubble and tuck the context behind
  // a disclosure so the chat stays readable (live and on restore alike).
  const nodeCtx = useMemo(() => (item.role === 'user' ? parseNodeContextQuery(item.content) : null), [item.role, item.content])
  return (
    <div
      className={`${styles.message} ${
        item.role === 'user' ? styles.messageUser : styles.messageAssistant
      } ${item.isGuidance ? styles.messageGuidance : ''}`}
    >
      <div className={styles.messageIcon}>
        {item.role === 'user' ? <User size={14} /> : <Bot size={14} />}
      </div>
      <div className={styles.messageContent}>
        {item.isGuidance && (
          <span className={styles.guidanceBadge}>Guidance</span>
        )}
        {nodeCtx ? (
          <>
            <span className={styles.nodeContextBadge}>{nodeCtx.nodeLabel}</span>
            <div className={styles.messageText}>
              <PlainMarkdown content={nodeCtx.request} />
            </div>
            <details className={styles.nodeContextDetails}>
              <summary>Node context sent to the agent</summary>
              <pre className={styles.nodeContextPre}>{nodeCtx.context}</pre>
            </details>
          </>
        ) : (
          <>
            {item.responseTier === 'full_report' && (
              <div className={styles.reportHeader}>
                <span className={styles.reportBadge}>Report</span>
              </div>
            )}
            {item.responseTier === 'summary' && (
              <div className={styles.reportHeader}>
                <span className={styles.summaryBadge}>Summary</span>
              </div>
            )}
            <div
              className={styles.messageText}
              {...(item.responseTier === 'full_report' || item.responseTier === 'summary' ? { 'data-report-content': true } : {})}
            >
              <MessageMarkdown content={item.content} />
            </div>

            {item.role === 'assistant' && !item.isGuidance && (
              <button
                className={`${styles.copyButton} ${copied ? styles.copyButtonCopied : ''}`}
                onClick={() => copy(item.content)}
                title="Copy to clipboard"
              >
                {copied ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy</>}
              </button>
            )}
          </>
        )}

        {item.error && (
          <div className={styles.errorBadge}>
            <AlertCircle size={12} />
            <span>{item.error}</span>
          </div>
        )}
      </div>
    </div>
  )
})

const FileItem = memo(function FileItem({ file }: { file: FileDownloadItem }) {
  return (
    <FileDownloadCard
      filepath={file.filepath}
      filename={file.filename}
      description={file.description}
      source={file.source}
      projectId={file.projectId}
    />
  )
})

// ─── The window of items on screen (S-4) ───────────────────────────────────

function itemCount(group: GroupedItem): number {
  return group.type === 'timeline' ? (group.content as TimelineGroupItem[]).length : 1
}

function keyOf(group: GroupedItem): string {
  if (group.key) return group.key
  if (group.type === 'timeline') return `timeline-${(group.content as TimelineGroupItem[])[0]?.id}`
  return (group.content as Message | FileDownloadItem).id
}

// A group cut at the window's top edge, kept while the cut stays where it is.
const cutGroups = new WeakMap<GroupedItem, { skip: number; group: GroupedItem }>()

/** The groups after the first `skip` items: a timeline group the edge falls in keeps its tail. */
export function groupsAfter(groups: readonly GroupedItem[], skip: number): GroupedItem[] {
  let left = skip
  let i = 0
  while (i < groups.length && left >= itemCount(groups[i])) {
    left -= itemCount(groups[i])
    i++
  }
  const rest = groups.slice(i)
  if (left === 0 || rest.length === 0) return rest
  const edge = rest[0]
  let cut = cutGroups.get(edge)
  if (!cut || cut.skip !== left) {
    cut = { skip: left, group: { ...edge, key: keyOf(edge), content: (edge.content as TimelineGroupItem[]).slice(left) } }
    cutGroups.set(edge, cut)
  }
  return [cut.group, ...rest.slice(1)]
}

/**
 * A callback whose identity never changes and that always calls the latest `fn`: the memoized
 * timeline keeps its memo when the drawer hands down a new handler (they change with chatItems).
 */
function useStableCallback<A extends unknown[]>(fn: ((...args: A) => void) | undefined): ((...args: A) => void) | undefined {
  const ref = useRef(fn)
  useLayoutEffect(() => { ref.current = fn })
  const stable = useCallback((...args: A) => ref.current?.(...args), [])
  return fn ? stable : undefined
}

export function ChatArea({
  messagesContainerRef,
  messagesEndRef,
  checkIfAtBottom,
  chatItems,
  groupedChatItems,
  history,
  isLoading,
  todoList,
  statusWord,
  isConnected,
  setInputValue,
  missingApiKeys,
  openApiKeyModal,
  handleTimelineToolConfirmation,
  handleToolStop,
  loop,
  rateLimitWord,
  sandboxWord,
}: ChatAreaProps) {
  // Live KPI chips for the Todos bar, derived from data already in chatItems
  // (see agentStatus.ts). Single reverse scan, no extra state.
  const agentStatus = useMemo(() => deriveAgentStatus(chatItems), [chatItems])
  const showAgentStatus = hasAgentStatus(agentStatus) || Boolean(loop?.chip)

  const onAddApiKey = useStableCallback(openApiKeyModal)
  const onToolConfirmation = useStableCallback(handleTimelineToolConfirmation)
  const onToolStop = useStableCallback(handleToolStop)

  // The window starts at an item's position since the timeline was replaced (evicted items
  // included), so appends grow it at the bottom and the cap sliding under it moves nothing, until
  // it holds `limit` items: then its top follows the end. A replaced timeline (a restore, a new
  // chat) shows its newest items first, older ones on scroll, each step raising the limit.
  const generation = history?.generation ?? 0
  const earlierKept = history?.earlierCount ?? 0
  const evicted = earlierKept + (history?.droppedCount ?? 0)
  const end = evicted + chatItems.length
  const newestFirst = evicted + Math.max(0, chatItems.length - FIRST_ITEMS_SHOWN)
  const [anchor, setAnchor] = useState(() => ({ generation, first: newestFirst, limit: MAX_ITEMS_SHOWN }))
  let { first, limit } = anchor
  // A replace while the drawer is closed publishes an empty timeline first: the window is placed
  // when the new items are there.
  if (anchor.generation !== generation && chatItems.length > 0) {
    first = newestFirst
    limit = MAX_ITEMS_SHOWN
    setAnchor({ generation, first, limit })
  }
  const oldestKept = evicted - earlierKept
  first = Math.max(first, oldestKept, end - limit)

  const earlierShown = Math.max(0, evicted - first)
  const { loadEarlier } = history ?? {}
  const earlierGroups = useMemo(
    () => (earlierShown > 0 && loadEarlier ? groupChatItems(loadEarlier(earlierShown)) : []),
    [earlierShown, loadEarlier],
  )
  const liveGroups = useMemo(
    () => groupsAfter(groupedChatItems, Math.max(0, first - evicted)),
    [groupedChatItems, first, evicted],
  )
  const shownGroups = earlierGroups.length > 0 ? [...earlierGroups, ...liveGroups] : liveGroups
  const hiddenAbove = first - oldestKept
  const droppedAbove = hiddenAbove === 0 ? (history?.droppedCount ?? 0) : 0

  const showMore = useCallback(() => {
    setAnchor(a => {
      // The top as `a` places it now (a click this render may have moved it already), never the
      // stale `a.first` a limit has since pushed down.
      const top = Math.max(a.first, oldestKept, end - a.limit)
      const next = Math.max(oldestKept, Math.min(top, first) - MORE_ITEMS_STEP)
      return { ...a, first: next, limit: Math.max(a.limit, end - next) }
    })
  }, [oldestKept, first, end])

  // Scrolling up to the top of what is shown brings in the next items. The observer is made again
  // after each step, whose first report says whether the top is still in view, never per append.
  const sentinelRef = useRef<HTMLDivElement>(null)
  const onTopInView = useStableCallback(showMore)
  const hasHidden = hiddenAbove > 0
  useEffect(() => {
    const sentinel = sentinelRef.current
    if (!sentinel || !hasHidden || !onTopInView || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver(
      (entries) => { if (entries.some(e => e.isIntersecting)) onTopInView() },
      { root: messagesContainerRef.current, rootMargin: '200px 0px 0px 0px' },
    )
    observer.observe(sentinel)
    return () => observer.disconnect()
  }, [hasHidden, anchor, onTopInView, messagesContainerRef])

  return (
    <>
      {(todoList.length > 0 || showAgentStatus) && (
        <div className={styles.todoWidgetContainer}>
          <TodoListWidget
            items={todoList}
            headerRight={showAgentStatus ? (
              <AgentStatusChips {...agentStatus} loopActive={loop?.chip} loopUnattended={loop?.unattended} />
            ) : undefined}
          />
        </div>
      )}

      <div className={styles.messages} ref={messagesContainerRef} onScroll={checkIfAtBottom}>
        {chatItems.length === 0 && (
          <div className={styles.emptyState}>
            <div className={styles.emptyIcon}>
              <img src="/logo.png" alt="RedAmon" width={72} height={72} style={{ objectFit: 'contain' }} />
            </div>
            <h3 className={styles.emptyTitle}>How can I help you?</h3>
            <p className={styles.emptyDescription}>
              Ask me about recon data, vulnerabilities, exploitation, or post-exploitation activities.
            </p>
            <SuggestionPanels isConnected={isConnected} setInputValue={setInputValue} />
          </div>
        )}

        {hiddenAbove > 0 && (
          <div ref={sentinelRef} className={styles.earlierItems}>
            <button type="button" className={styles.earlierItemsButton} onClick={showMore}>
              Show earlier messages ({hiddenAbove.toLocaleString()} more)
            </button>
          </div>
        )}
        {droppedAbove > 0 && (
          <div className={styles.earlierItems}>{droppedAbove.toLocaleString()} earlier items are no longer kept in this view</div>
        )}

        {shownGroups.map((groupItem, index) => {
          const key = keyOf(groupItem)
          if (groupItem.type === 'message') {
            return <MessageItem key={key} item={groupItem.content as Message} />
          } else if (groupItem.type === 'file_download') {
            return <FileItem key={key} file={groupItem.content as FileDownloadItem} />
          }
          return (
            <AgentTimeline
              key={key}
              items={groupItem.content as TimelineGroupItem[]}
              isStreaming={isLoading && index === shownGroups.length - 1}
              missingApiKeys={missingApiKeys}
              onAddApiKey={onAddApiKey}
              onToolConfirmation={onToolConfirmation}
              onToolStop={onToolStop}
            />
          )
        })}

        {isLoading && (
          <LoadingIndicator
            word={rateLimitWord ?? sandboxWord ?? loop?.statusWord ?? statusWord ?? null}
            wordKey={rateLimitWord ? 'rate-limit' : sandboxWord ? 'sandbox' : loop?.statusWord ?? statusWord ?? null}
          />
        )}

        {loop && loop.notices.length > 0 && (
          <div className={styles.loopNotices} role="status">
            {loop.notices.map(n => (
              <div key={n.text} className={`${styles.loopNotice} ${styles[`loopNotice_${n.tone}`] ?? ''}`}>
                <span>{n.text}</span>
                {n.links && (
                  <span className={styles.loopNoticeLinks}>
                    <a href={LOOP_WIKI_URL} target="_blank" rel="noopener noreferrer">Set up Agent in the Loop</a>
                    <a href={LOOP_SETTINGS_URL}>Global Settings → MCP Server</a>
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>
    </>
  )
}
