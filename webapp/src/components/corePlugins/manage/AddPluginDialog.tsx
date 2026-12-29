'use client'

import { useId, useState } from 'react'
import { Modal } from '@/components/ui'
import { PluginBadges } from '@/components/plugins/PluginBadge'
import type { AddedPlugins, OfferedPlugin } from '@/lib/corePlugins/addPlugin'
import { longDate } from '@/lib/corePlugins/copy'
import { addPlugin, storeSandboxedKey, useReloadPlugins } from '../client'
import { KeyField } from '../access/AccessKeyDialog'
import { ConfirmAsRoot } from './ConfirmAsRoot'
import styles from './manage.module.css'

interface AddPluginDialogProps {
  /** The reader is Root: a Core plugin can be added too, and it takes the password. */
  root: boolean
  onInstall: (offer: OfferedPlugin) => void
  onClose: () => void
}

/** Adds a plugin by its access key or, a public Core one, by its repository, and shows what it opens. Installs nothing by itself. */
export function AddPluginDialog({ root, onInstall, onClose }: AddPluginDialogProps) {
  const [key, setKey] = useState('')
  const [repository, setRepository] = useState('')
  const [added, setAdded] = useState<AddedPlugins | 'sandboxed' | null>(null)
  const field = useId()
  const reload = useReloadPlugins()
  const filled = [key, repository].filter((v) => v.trim() !== '').length

  const add = async (password: string) => {
    if (!root) {
      await storeSandboxedKey(key.trim())
      setAdded('sandboxed')
    } else {
      setAdded(await addPlugin(key.trim() ? { accessKey: key.trim() } : { repository: repository.trim() }, password))
    }
    setKey('')
    await reload()
  }

  if (added !== null) return <Added added={added} onInstall={onInstall} onClose={onClose} />
  return (
    <ConfirmAsRoot title="Add plugin" confirmLabel="Check" ready={filled === 1} password={root} onConfirm={add} onClose={onClose}>
      <p>RedAmon asks GitHub what it opens, checks its signature, and shows you the versions. Nothing is installed yet.</p>
      <KeyField value={key} onChange={setKey} />
      {root && (
        <div className={styles.field}>
          <label className="formLabel" htmlFor={field}>Or the repository of a public Core plugin</label>
          <input id={field} className="formInput" placeholder="owner/redamon-dist-name" value={repository} onChange={(e) => setRepository(e.target.value)} autoComplete="off" spellCheck={false} />
        </div>
      )}
      {filled > 1 && <p role="status">Fill in one of the two.</p>}
    </ConfirmAsRoot>
  )
}

function Added({ added, onInstall, onClose }: { added: AddedPlugins | 'sandboxed'; onInstall: (offer: OfferedPlugin) => void; onClose: () => void }) {
  return (
    <Modal isOpen onClose={onClose} title="Plugin added" footer={<button type="button" className="secondaryButton" onClick={onClose}>Close</button>}>
      <div className={styles.form}>
        {added === 'sandboxed' ? <p>The access key is stored. What it opens is on this page now, ready to install.</p> : (
          <>
            {added.endDate && <p>The access key is stored, and good until {longDate(added.endDate)}.</p>}
            {added.plugins.map((p) => (
              <div key={p.id} className={styles.choice}>
                <span className={styles.choiceText}>
                  <strong>{p.displayName} <PluginBadges runtime={p.runtime} access={p.access} /></strong>
                  {p.description}
                  <span className={styles.muted}>
                    {' '}{p.versions[0] ? `Newest version: ${p.versions[0].version}.` : 'It has no version yet.'}
                    {p.installedVersion && ` Installed: ${p.installedVersion}.`}
                  </span>
                </span>
                {p.runtime === 'core'
                  ? p.versions.length > 0 && <button type="button" className="primaryButton" onClick={() => onInstall(p)}>{p.installedVersion ? 'Update…' : 'Install…'}</button>
                  : <span className={styles.muted}>Install it from its card.</span>}
              </div>
            ))}
          </>
        )}
      </div>
    </Modal>
  )
}
