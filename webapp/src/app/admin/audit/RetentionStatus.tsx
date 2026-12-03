'use client'

import { History } from 'lucide-react'
import { GuardedLink } from '@/components/GuardedLink'
import { keptText, retentionOf, type RetentionView } from '../instance/AuditRetentionPanel'
import type { InstanceSettingsView } from '../instance/instanceView'
import { useInstanceSettings } from '../instance/useInstanceSettings'
import styles from './audit.module.css'

const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' })

function retentionStatusOf(settings: InstanceSettingsView): { retention: RetentionView; canManage: boolean } | null {
  const retention = retentionOf(settings)
  return retention ? { retention, canManage: settings.canManageAuditRetention === true } : null
}

/**
 * One line on the audit viewer: how long rows are kept, and a change waiting its delay, from the
 * cached instance settings (administrators, governance switch on). Says nothing when they cannot be read:
 * the viewer works without it. Root, who changes it, gets the link to the Instance page.
 */
export function RetentionStatus() {
  const state = useInstanceSettings({ select: retentionStatusOf }).data ?? null
  if (!state) return null
  const { retention, canManage } = state
  return (
    <p className={styles.retention} role="status">
      <History size={14} aria-hidden="true" className={styles.retentionIcon} />
      Audit rows: {keptText(retention.days).toLowerCase()}.
      {retention.pending && ` From ${day(retention.pending.effectiveAt)}: ${keptText(retention.pending.days).toLowerCase()}.`}
      {canManage && <> <GuardedLink href="/admin/instance#retention">Change the audit retention</GuardedLink></>}
    </p>
  )
}
