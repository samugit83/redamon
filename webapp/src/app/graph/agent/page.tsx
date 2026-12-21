'use client'

/**
 * The agent's full-screen tab: one chat of the person's beside its project's Workspace, nothing else
 * of the app (AppLayout draws no header, footer or Navigator here). Opened from the drawer's expand
 * button or a history row, so each session can have a tab of its own; the tab's URL and title follow
 * the chat on screen. What it may show is decided where the drawer's is: the chat refuses without
 * agent:chat (AgentDrawer) and every read goes through the routes' own permission checks.
 */
import { useCallback, useEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import { useProject } from '@/providers/ProjectProvider'
import { useSession } from '@/hooks'
import { useProjectFieldSave } from '@/hooks/useProjectFieldSave'
import { useProjectAccess } from '@/hooks/useRefusal'
import { useProjectOwnerCatalog } from '@/hooks/useProjectOwnerCatalog'
import { OwnerCatalogContext } from '@/hooks/useOwnerCatalog'
import { useConversationList } from '@/hooks/useConversations'
import { ThemeToggle } from '@/components/ThemeToggle'
import strip from '@/components/ui/BrandStrip/BrandStrip.module.css'
import { AgentDrawer } from '../components/AIAssistantDrawer/AgentDrawer'
import type { AIAssistantDrawerProps, PendingChatOpen } from '../components/AIAssistantDrawer/types'
import { FileSystemDrawer } from '../components/FileSystemDrawer'
import { parseAgentTabSession } from '../deepLinks'
import {
  AGENT_MIN_PX, DEFAULT_SPLIT, SPLITTER_PX, SPLIT_STEP, WORKSPACE_MIN_PX,
  announceAgentGraphWrite, readSplit, readWorkspaceShown, splitRatio, workspaceWidth, writeSplit, writeWorkspaceShown,
} from './agentTab'
import styles from './AgentTab.module.css'

const TITLE_SUFFIX = 'AI Agent · RedAmon'
const NOOP = () => {}

export default function AgentTabPage() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const { projectId, userId, currentProject, setCurrentProject, isLoading } = useProject()
  const { sessionId, resetSession, switchSession } = useSession()

  // The chat the link names, opened once; from then on the URL follows the chat on screen.
  const [pendingChatOpen, setPendingChatOpen] = useState<PendingChatOpen | null>(() => {
    const linked = parseAgentTabSession(searchParams)
    return linked ? { token: Date.now(), sessionId: linked } : null
  })
  const consumeChatOpen = useCallback(() => setPendingChatOpen(null), [])
  useTabLocation(projectId, sessionId, pendingChatOpen === null)

  const saveProjectField = useProjectFieldSave(projectId, currentProject, setCurrentProject)
  const toggleStealth = useCallback(
    (value: boolean) => saveProjectField('stealthMode', value, 'Could not change Stealth Mode'),
    [saveProjectField])
  // On a project the person does not own, the agent runs on the owner's models (as in the drawer).
  const ownerCatalog = useProjectOwnerCatalog(projectId, useProjectAccess(projectId), { models: true })
  const announceGraphWrite = useCallback(() => {
    if (projectId) announceAgentGraphWrite(projectId)
  }, [projectId])

  if (!isLoading && !projectId) {
    return (
      <div className={styles.app}>
        <div className={styles.message}>
          <h2>No project selected</h2>
          <p>This tab opens one project&apos;s agent. Pick the project, then open its agent again.</p>
          <button className="primaryButton" onClick={() => router.push('/projects')}>Go to Projects</button>
        </div>
      </div>
    )
  }
  if (!projectId || !userId || !sessionId) return <div className={styles.app} aria-busy="true" />

  return (
    <OwnerCatalogContext.Provider value={ownerCatalog}>
      <AgentTabLayout
        projectId={projectId}
        projectName={currentProject?.name ?? null}
        agent={{
          isOpen: true,
          onClose: NOOP,
          userId,
          projectId,
          sessionId,
          onResetSession: resetSession,
          onSwitchSession: switchSession,
          modelName: currentProject?.agentOpenaiModel,
          toolPhaseMap: currentProject?.agentToolPhaseMap,
          stealthMode: currentProject?.stealthMode,
          onToggleStealth: toggleStealth,
          onRefetchGraph: announceGraphWrite,
          requireToolConfirmation: currentProject?.agentRequireToolConfirmation ?? true,
          pendingChatOpen,
          onPendingChatOpenConsumed: consumeChatOpen,
          restoreAtMount: false,
        }}
      />
    </OwnerCatalogContext.Provider>
  )
}

/**
 * The tab's URL names its chat once that chat is one of the person's saved sessions (a new chat has
 * nothing to reopen yet), and its title is the chat's, so several tabs tell apart. Left alone while
 * the link's own chat is still opening.
 */
function useTabLocation(projectId: string | null, sessionId: string, settled: boolean) {
  const { data: rows } = useConversationList(projectId)
  const own = rows?.find((c) => c.sessionId === sessionId && c.access?.mine !== false)
  const ownTitle = own ? own.title || 'Session' : null

  useEffect(() => {
    if (!settled || !projectId || !sessionId) return
    const { pathname, search, hash } = window.location
    const params = new URLSearchParams(search)
    params.set('project', projectId)
    // An older session than the list holds keeps the link that opened it.
    if (ownTitle !== null) params.set('session', sessionId)
    else if (params.get('session') !== sessionId) params.delete('session')
    const next = `${pathname}?${params.toString()}${hash}`
    if (next !== `${pathname}${search}${hash}`) window.history.replaceState(null, '', next)
    const named = params.get('session') === sessionId
    document.title = ownTitle !== null ? `${ownTitle} · ${TITLE_SUFFIX}` : named ? TITLE_SUFFIX : `New session · ${TITLE_SUFFIX}`
  }, [settled, projectId, sessionId, ownTitle])
}

type TabAgentProps = Omit<AIAssistantDrawerProps, 'variant' | 'headerSlot' | 'isWorkspaceShown' | 'onOpenFileSystem' | 'headerExtra'>

/**
 * The bar, the two panes and the handle between them. Mounted on the client only (the page waits
 * for its session id), so the split and the Workspace's state are read from this browser at once.
 */
function AgentTabLayout({ projectId, projectName, agent }: { projectId: string; projectName: string | null; agent: TabAgentProps }) {
  const [wsShown, setWsShown] = useState(readWorkspaceShown)
  const [ratio, setRatio] = useState(readSplit)
  const [total, setTotal] = useState(() => window.innerWidth)
  const [dragging, setDragging] = useState(false)
  const [wsSlot, setWsSlot] = useState<HTMLDivElement | null>(null)
  const [agentSlot, setAgentSlot] = useState<HTMLDivElement | null>(null)
  const ratioRef = useRef(ratio)
  useEffect(() => { ratioRef.current = ratio }, [ratio])

  useEffect(() => {
    const onResize = () => setTotal(window.innerWidth)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  const wsPx = workspaceWidth(ratio, total)
  const toggleWorkspace = useCallback(() => {
    setWsShown((shown) => {
      writeWorkspaceShown(!shown)
      return !shown
    })
  }, [])

  const commit = useCallback((next: number) => {
    setRatio(next)
    writeSplit(next)
  }, [])

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return
    e.preventDefault()
    e.currentTarget.setPointerCapture?.(e.pointerId)
    setDragging(true)
  }
  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging) return
    const width = workspaceWidth(splitRatio(e.clientX - SPLITTER_PX / 2, total), total)
    setRatio(splitRatio(width, total))
  }
  const endDrag = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging) return
    e.currentTarget.releasePointerCapture?.(e.pointerId)
    setDragging(false)
    writeSplit(ratioRef.current)
  }
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const room = total - SPLITTER_PX
    const step = e.key === 'ArrowLeft' ? -SPLIT_STEP : e.key === 'ArrowRight' ? SPLIT_STEP : 0
    let next: number | null = null
    if (step) next = splitRatio(workspaceWidth(ratio + step, total), total)
    else if (e.key === 'Home') next = splitRatio(WORKSPACE_MIN_PX, total)
    else if (e.key === 'End') next = splitRatio(room - AGENT_MIN_PX, total)
    if (next === null) return
    e.preventDefault()
    commit(splitRatio(workspaceWidth(next, total), total))
  }

  const wsPercent = Math.round((wsPx / Math.max(1, total - SPLITTER_PX)) * 100)
  const headerExtra = (
    <div className={styles.headerExtra}>
      <span className={styles.divider} aria-hidden="true" />
      <div className={styles.themePlate}>
        <ThemeToggle />
      </div>
    </div>
  )

  return (
    <div
      className={`${styles.app} ${dragging ? styles.dragging : ''}`}
      style={{ '--ws-px': `${wsPx}px`, '--split-w': `${SPLITTER_PX}px` } as CSSProperties}
    >
      <header className={styles.bar}>
        {wsShown && <div ref={setWsSlot} className={styles.barWs} />}
        {wsShown && <div className={`${strip.stripBase} ${styles.barSeam}`} aria-hidden="true" />}
        <div ref={setAgentSlot} className={styles.barAgent} />
      </header>
      <div className={styles.main}>
        {wsShown && (
          <>
            <section className={styles.paneWs} aria-label="Agent Workspace">
              <FileSystemDrawer
                isOpen
                onClose={NOOP}
                projectId={projectId}
                projectName={projectName}
                variant="panel"
                headerSlot={wsSlot}
              />
            </section>
            <div
              className={styles.splitter}
              role="separator"
              aria-orientation="vertical"
              aria-label="Resize the Workspace and the agent"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={wsPercent}
              tabIndex={0}
              title="Drag to resize · double-click to reset · arrow keys when focused"
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={endDrag}
              onPointerCancel={endDrag}
              onDoubleClick={() => commit(DEFAULT_SPLIT)}
              onKeyDown={onKeyDown}
            >
              <span className={styles.grip} aria-hidden="true" />
            </div>
          </>
        )}
        <section className={styles.paneAgent} aria-label="AI Agent">
          <AgentDrawer
            {...agent}
            variant="tab"
            headerSlot={agentSlot}
            isWorkspaceShown={wsShown}
            onOpenFileSystem={toggleWorkspace}
            headerExtra={headerExtra}
          />
        </section>
      </div>
      {dragging && (
        <div className={styles.pill} role="status">
          Workspace {wsPercent}% · Agent {100 - wsPercent}%
        </div>
      )}
    </div>
  )
}
