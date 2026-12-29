'use client'

import { useId, useState, type FormEvent, type ReactNode } from 'react'
import { Modal } from '@/components/ui'
import { ApiError, errorMessage } from '@/lib/apiError'
import styles from './manage.module.css'

interface ConfirmAsRootProps {
  title: string
  children: ReactNode
  confirmLabel: string
  /** Deletes something: the button says so in its colour too. */
  danger?: boolean
  /** Everything but the password is filled in. */
  ready?: boolean
  /** Without it no password is asked: the action is not one of Root's. */
  password?: boolean
  size?: 'small' | 'default' | 'large'
  onConfirm: (password: string) => Promise<void>
  onClose: () => void
}

/**
 * A dialog that ends in Root's own password, which goes with that one request and is never kept. A
 * refusal stays on screen with what stands in the way; the dialog closes only by its caller.
 */
export function ConfirmAsRoot({ title, children, confirmLabel, danger = false, ready = true, password: asks = true, size = 'default', onConfirm, onClose }: ConfirmAsRootProps) {
  const field = useId()
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [refused, setRefused] = useState<{ message: string; details: string[] } | null>(null)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending || !ready || (asks && !password)) return
    setPending(true)
    setRefused(null)
    try {
      await onConfirm(password)
    } catch (e) {
      setRefused({ message: errorMessage(e, 'It was refused'), details: e instanceof ApiError ? e.details ?? [] : [] })
    } finally {
      setPending(false)
      setPassword('')
    }
  }

  return (
    <Modal isOpen onClose={pending ? () => {} : onClose} title={title} size={size}>
      <form onSubmit={submit} className={styles.form} noValidate>
        {children}
        {asks && (
          <div className={styles.field}>
            <label className="formLabel" htmlFor={field}>Your password</label>
            <input
              id={field} type="password" className="formInput" value={password} autoComplete="current-password"
              onChange={(e) => setPassword(e.target.value)} disabled={pending}
            />
          </div>
        )}
        {refused && (
          <div className={styles.refused} role="alert">
            {refused.message}
            {refused.details.length > 0 && <ul>{refused.details.map((d) => <li key={d}>{d}</li>)}</ul>}
          </div>
        )}
        <div className={styles.buttons}>
          <button type="button" className="secondaryButton" onClick={onClose} disabled={pending}>Cancel</button>
          <button type="submit" className={danger ? `secondaryButton ${styles.danger}` : 'primaryButton'} disabled={pending || !ready || (asks && !password)}>
            {pending ? 'Checking…' : confirmLabel}
          </button>
        </div>
      </form>
    </Modal>
  )
}
