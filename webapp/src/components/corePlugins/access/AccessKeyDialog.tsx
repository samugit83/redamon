'use client'

import { useId, useState } from 'react'
import { renewCoreAccess, storeSandboxedKey, useReloadPlugins } from '../client'
import { ConfirmAsRoot } from '../manage/ConfirmAsRoot'
import styles from '../manage/manage.module.css'

export function KeyField({ value, onChange }: { value: string; onChange: (key: string) => void }) {
  const id = useId()
  return (
    <div className={styles.field}>
      <label className="formLabel" htmlFor={id}>Access key</label>
      {/* Not a password field: browsers would offer to save the key as a login. */}
      <textarea
        id={id} className={`formInput ${styles.key}`} value={value} onChange={(e) => onChange(e.target.value)}
        autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false}
      />
    </div>
  )
}

interface AccessKeyDialogProps {
  plugin: { pluginId: string; displayName: string; runtime: 'core' | 'sandboxed' }
  onClose: () => void
}

/** Renews the access to an installed plugin. The key is checked with GitHub first, and access is back at once. */
export function AccessKeyDialog({ plugin: { pluginId, displayName, runtime }, onClose }: AccessKeyDialogProps) {
  const [key, setKey] = useState('')
  const reload = useReloadPlugins()
  const store = async (password: string) => {
    await (runtime === 'core' ? renewCoreAccess(pluginId, key.trim(), password) : storeSandboxedKey(key.trim(), pluginId))
    setKey('')
    await reload()
    onClose()
  }
  return (
    <ConfirmAsRoot title={`New access key for ${displayName}`} confirmLabel="Check and store" ready={key.trim() !== ''} password={runtime === 'core'} onConfirm={store} onClose={onClose}>
      <p>RedAmon checks the key with GitHub, stores it encrypted, and restores access at once. Nothing is rebuilt.</p>
      <KeyField value={key} onChange={setKey} />
    </ConfirmAsRoot>
  )
}
