'use client'

import { AppWindow } from 'lucide-react'
import styles from './AIAssistantDrawer.module.css'

/**
 * In place of the composer while another view of the person's holds this session (the full-screen
 * tab, another browser tab): the agent keeps one socket per session, so nothing streams here until
 * it is taken back. Taking it back moves the other view to this same notice.
 */
export function SessionElsewhereNotice({ onUseHere }: { onUseHere: () => void }) {
  return (
    <div className={styles.readOnlyNotice} role="status">
      <AppWindow size={13} aria-hidden="true" />
      <div className={styles.readOnlyNoticeText}>
        <strong>This session is open in another tab.</strong> Use it here to see its live progress and send messages; the other tab then pauses.
      </div>
      <button type="button" className={styles.readOnlyNoticeButton} onClick={onUseHere}>
        Use here
      </button>
    </div>
  )
}
