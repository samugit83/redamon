'use client'

import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { Modal } from '@/components/ui'
import { longDate } from '@/lib/corePlugins/copy'
import type { StateNotice } from '@/lib/corePlugins/coreState'
import { readRemovalPlan } from '../client'
import styles from '../manage/manage.module.css'
import { AccessHelpText } from './AccessHelp'

interface LockedDialogProps {
  notice: Pick<StateNotice, 'pluginId' | 'displayName' | 'runtime' | 'endsAt' | 'locksAt' | 'accessHelp'>
  onRenew: () => void
  onRemove: (deleteData: boolean) => void
  /** Closing it is the choice to stay locked. */
  onClose: () => void
}

/** What whoever manages a locked plugin can do about it. Nothing here happens by itself, and closing it changes nothing. */
export function LockedDialog({ notice, onRenew, onRemove, onClose }: LockedDialogProps) {
  const { pluginId, displayName, runtime, endsAt, locksAt, accessHelp } = notice
  const core = runtime === 'core'
  const plan = useQuery({ queryKey: ['core-plugins', 'removal-plan', pluginId], queryFn: () => readRemovalPlan(pluginId), enabled: core, retry: false, staleTime: 0 })
  return (
    <Modal isOpen onClose={onClose} title={`${displayName} is locked`} footer={<button type="button" className="secondaryButton" onClick={onClose}>Stay locked</button>}>
      <div className={styles.form}>
        <p>
          {endsAt ? `Access ended on ${longDate(endsAt)}` : 'Access has ended'}{locksAt ? `, and ${displayName} was locked on ${longDate(locksAt)}` : ''}.
          {' '}It starts nothing new. What it made stays, and can be read, exported and deleted.
        </p>
        {accessHelp && <p><strong>How to renew:</strong> <AccessHelpText text={accessHelp} /></p>}
        {plan.data?.refusal && (
          <div className={styles.warning}>
            It can&apos;t be removed right now. {plan.data.refusal.message}
          </div>
        )}
        <div className={styles.choices}>
          <Choice title="Renew" text="Paste a new access key. Access is back at once, and nothing is rebuilt.">
            <button type="button" className="primaryButton" onClick={onRenew}>Paste a new access key</button>
          </Choice>
          <Choice title="Stay locked" text="Nothing changes. You can choose again at any time, here or on the Plugins page.">
            <button type="button" className="secondaryButton" onClick={onClose}>Close</button>
          </Choice>
          {core ? (
            <>
              <Choice title="Remove plugin" text="Back to standard RedAmon after a rebuild. Its data stays, and is there again after a reinstall.">
                <button type="button" className="secondaryButton" onClick={() => onRemove(false)}>Remove plugin…</button>
              </Choice>
              <Choice title="Remove plugin and delete its data" text="Back to what RedAmon was before the plugin. This can't be undone.">
                <button type="button" className={`secondaryButton ${styles.danger}`} onClick={() => onRemove(true)}>Remove and delete…</button>
              </Choice>
            </>
          ) : (
            <Choice title="Uninstall" text="On its card, keeping its data or deleting it.">
              <Link href="/plugins" className="secondaryButton" onClick={onClose}>Open Plugins</Link>
            </Choice>
          )}
        </div>
      </div>
    </Modal>
  )
}

function Choice({ title, text, children }: { title: string; text: string; children: React.ReactNode }) {
  return (
    <div className={styles.choice}>
      <span className={styles.choiceText}><strong>{title}</strong>{text}</span>
      {children}
    </div>
  )
}
