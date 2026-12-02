'use client'

import {
  createContext,
  useContext,
  useState,
  useCallback,
  useMemo,
  useRef,
  ReactNode,
} from 'react'
import { Modal } from '../Modal'
import styles from './AlertModal.module.css'

type AlertType = 'info' | 'error' | 'warning' | 'confirm' | 'danger-confirm'

/** Optional per-call button labels + a rich message (Scan Queue Phase 3). All
 * optional, so every existing caller keeps its two-arg (message, title) shape. */
export interface ConfirmOptions {
  confirmLabel?: string
  cancelLabel?: string
  /**
   * Modal width. Alerts default to `small`, which suits the one-line messages
   * that are most of them. A dialog carrying real explanation (the triage
   * confirm has headings, a numbered list and a cost estimate) asks for a
   * wider one rather than every alert in the app being widened for it.
   */
  size?: 'small' | 'default' | 'large' | 'full'
}

interface AlertState {
  type: AlertType
  title?: string
  message: ReactNode
  confirmLabel?: string
  cancelLabel?: string
  size?: ConfirmOptions['size']
  resolve: (value: boolean) => void
}

interface AlertContextValue {
  /** Show an informational alert modal. Returns a promise that resolves when dismissed. */
  alert: (message: string, title?: string) => Promise<void>
  /** Show an error alert modal. Returns a promise that resolves when dismissed. */
  alertError: (message: string, title?: string) => Promise<void>
  /** Show a warning alert modal. Returns a promise that resolves when dismissed. */
  alertWarning: (message: string, title?: string) => Promise<void>
  /** Show a confirmation modal. Returns true if confirmed, false if cancelled.
   * `message` may be a ReactNode and the button labels can be overridden. */
  confirm: (message: ReactNode, title?: string, options?: ConfirmOptions) => Promise<boolean>
  /** Show a destructive confirmation modal (red confirm button). Returns true if confirmed. */
  dangerConfirm: (message: ReactNode, title?: string, options?: ConfirmOptions) => Promise<boolean>
}

const AlertContext = createContext<AlertContextValue | null>(null)

export function useAlertModal() {
  const context = useContext(AlertContext)
  if (!context) {
    throw new Error('useAlertModal must be used within an AlertProvider')
  }
  return context
}

/**
 * The same dialogs, or null outside an AlertProvider: for a widget that also renders
 * outside the app shell (scan cards, their tests) and degrades instead of throwing.
 */
export function useOptionalAlertModal(): AlertContextValue | null {
  return useContext(AlertContext)
}

interface AlertProviderProps {
  children: ReactNode
}

export function AlertProvider({ children }: AlertProviderProps) {
  const [current, setCurrent] = useState<AlertState | null>(null)
  // The dialog on screen, read and written synchronously: two calls in one tick must see the first
  // one's dialog to queue behind it, and the callbacks stay stable instead of closing over `current`.
  const currentRef = useRef<AlertState | null>(null)
  const queueRef = useRef<AlertState[]>([])

  const enqueue = useCallback(
    (type: AlertType, message: ReactNode, title?: string, options?: ConfirmOptions): Promise<boolean> => {
      return new Promise<boolean>((resolve) => {
        const state: AlertState = {
          type, title, message, resolve,
          confirmLabel: options?.confirmLabel,
          cancelLabel: options?.cancelLabel,
          size: options?.size,
        }
        if (currentRef.current) {
          queueRef.current.push(state)
        } else {
          currentRef.current = state
          setCurrent(state)
        }
      })
    },
    []
  )

  const alert = useCallback(
    (message: string, title?: string) =>
      enqueue('info', message, title).then(() => {}),
    [enqueue]
  )

  const alertError = useCallback(
    (message: string, title?: string) =>
      enqueue('error', message, title ?? 'Error').then(() => {}),
    [enqueue]
  )

  const alertWarning = useCallback(
    (message: string, title?: string) =>
      enqueue('warning', message, title ?? 'Warning').then(() => {}),
    [enqueue]
  )

  const confirmFn = useCallback(
    (message: ReactNode, title?: string, options?: ConfirmOptions) =>
      enqueue('confirm', message, title ?? 'Confirm', options),
    [enqueue]
  )

  const dangerConfirm = useCallback(
    (message: ReactNode, title?: string, options?: ConfirmOptions) =>
      enqueue('danger-confirm', message, title ?? 'Confirm', options),
    [enqueue]
  )

  // Answers the dialog that was drawn, never the one after it: a second click, or the overlay and a
  // button in the same tick, would otherwise answer the next queued confirm without its being seen.
  const handleResolve = useCallback(
    (answered: AlertState | null, value: boolean) => {
      if (!answered || currentRef.current !== answered) return
      const next = queueRef.current.shift() ?? null
      currentRef.current = next
      setCurrent(next)
      answered.resolve(value)
    },
    []
  )

  const value = useMemo<AlertContextValue>(
    () => ({ alert, alertError, alertWarning, confirm: confirmFn, dangerConfirm }),
    [alert, alertError, alertWarning, confirmFn, dangerConfirm]
  )

  const isConfirm = current?.type === 'confirm' || current?.type === 'danger-confirm'

  return (
    <AlertContext.Provider value={value}>
      {children}
      <Modal
        isOpen={!!current}
        onClose={() => handleResolve(current, false)}
        title={current?.title}
        size={current?.size ?? 'small'}
        closeOnOverlayClick={!isConfirm}
        showCloseButton={!isConfirm}
        footer={
          current && (
            <div className={styles.actions}>
              {isConfirm ? (
                <>
                  <button
                    type="button"
                    className={styles.btnSecondary}
                    onClick={() => handleResolve(current, false)}
                  >
                    {current.cancelLabel ?? 'Cancel'}
                  </button>
                  <button
                    type="button"
                    className={
                      current.type === 'danger-confirm'
                        ? styles.btnDanger
                        : styles.btnPrimary
                    }
                    onClick={() => handleResolve(current, true)}
                  >
                    {current.confirmLabel ?? 'Confirm'}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className={styles.btnPrimary}
                  onClick={() => handleResolve(current, true)}
                >
                  OK
                </button>
              )}
            </div>
          )
        }
      >
        {/* A <div>, not a <p>: `message` is a ReactNode, and the triage
            confirm dialog nests headings and lists inside it. Block content
            inside a <p> is invalid HTML and React hoists it out of the
            paragraph, which breaks the styling. The class is unchanged, so
            every existing string caller looks exactly as before. */}
        {current && <div className={styles.message}>{current.message}</div>}
      </Modal>
    </AlertContext.Provider>
  )
}
