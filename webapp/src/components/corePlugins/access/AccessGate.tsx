'use client'

import { useId, type ReactNode } from 'react'
import { usePluginAccess } from './usePluginAccess'
import styles from './access.module.css'

/** A disabled fieldset turns off every button and field in it, for the mouse, the keyboard and a screen reader alike. */
export function AccessGate({ pluginId, action, children }: { pluginId: string; action: string; children: ReactNode }) {
  const { reason, allows } = usePluginAccess(pluginId)
  const why = useId()
  if (reason === null || allows(action)) return <>{children}</>
  return (
    <span className={styles.gate} title={reason}>
      <fieldset disabled className={styles.gated} aria-describedby={why}>{children}</fieldset>
      <span id={why} hidden>{reason}</span>
    </span>
  )
}
