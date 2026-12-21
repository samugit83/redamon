'use client'

import { createPortal } from 'react-dom'
import { Bot } from 'lucide-react'
import { useRefusal, type Refusal } from '@/hooks/useRefusal'
import { RefusalNotice } from '@/components/auth/ForbiddenNotice'
import { AIAssistantDrawer } from './AIAssistantDrawer'
import type { AIAssistantDrawerProps } from './types'
import strip from '@/components/ui/BrandStrip/BrandStrip.module.css'
import styles from './AIAssistantDrawer.module.css'

/**
 * The agent drawer the graph page mounts (step 3.16b, UI-12): the chat, or, for someone whose set
 * lacks agent:chat with the permissions switch on, the same drawer holding only the ForbiddenNotice.
 * The chat is then not mounted at all, so nothing of it is asked: no socket ticket (the ticket route
 * asks agent:chat), conversation list, keys or models. With the switch off, as before (DV-30). A read
 * share never reaches agent:chat's level (step 4.11): the drawer then says whose read access it is.
 * The full-screen tab mounts it too, as its agent pane.
 */
export function AgentDrawer(props: AIAssistantDrawerProps) {
  const refusal = useRefusal('agent:chat', props.projectId || null)
  if (refusal) return <RefusedAgentDrawer {...props} refusal={refusal} />
  return <AIAssistantDrawer {...props} />
}

function RefusedAgentDrawer({
  isOpen, onClose, refusal, variant = 'drawer', headerSlot, headerExtra,
}: Pick<AIAssistantDrawerProps, 'isOpen' | 'onClose' | 'variant' | 'headerSlot' | 'headerExtra'> & { refusal: Refusal }) {
  const inTab = variant === 'tab'
  const header = (
    <div className={`${strip.strip} ${styles.header} ${inTab ? styles.headerInTab : ''}`}>
      <div className={styles.headerLeft}>
        <div className={styles.headerIcon}>
          <Bot size={16} />
        </div>
        <div className={styles.headerText}>
          <h2 className={styles.title}>AI Agent</h2>
        </div>
      </div>
      <div className={styles.headerActions}>
        {!inTab && (
          <button className={styles.closeButton} onClick={onClose} aria-label="Close assistant">
            &times;
          </button>
        )}
        {headerExtra}
      </div>
    </div>
  )
  return (
    <div
      className={inTab ? styles.pane : `${styles.drawer} ${isOpen ? styles.drawerOpen : ''}`}
      aria-hidden={inTab ? undefined : !isOpen}
    >
      {inTab ? (headerSlot ? createPortal(header, headerSlot) : null) : header}
      <div className={styles.messages}>
        <RefusalNotice refusal={refusal} />
      </div>
    </div>
  )
}
