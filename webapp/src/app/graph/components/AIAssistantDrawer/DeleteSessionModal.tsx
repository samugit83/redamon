'use client'

import { useEffect, useState } from 'react'
import { AlertCircle, Loader2 } from 'lucide-react'
import { Modal } from '@/components/ui'
import { errorMessage, fetchJson } from '@/lib/apiError'
import type { AgentVulnerabilityMode, AgentVulnerabilityPreviewResponse } from '@/lib/agentVulnerabilities/types'
import styles from './ConversationHistory.module.css'

const PREVIEW_FAILED = 'Could not check the vulnerabilities the agent found'

type Preview =
  | { state: 'loading' }
  | { state: 'ready'; value: AgentVulnerabilityPreviewResponse }
  | { state: 'failed'; message: string }

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
const itOrThem = (n: number) => (n === 1 ? 'it' : 'them')

interface DeleteSessionModalProps {
  conversation: { id: string; title: string }
  onCancel: () => void
  /** Deletes the session with the chosen mode; the modal stays open, busy, until it settles. */
  onConfirm: (mode: AgentVulnerabilityMode) => void | Promise<void>
}

/**
 * The keep-or-delete modal of a session delete. Keeping the vulnerabilities the agent found is the
 * default; "Also delete" removes only the ones this session alone found and no person touched, needs
 * graph:edit (the server checks it again), and is not offered when the preview could not be read.
 * Mounted when it opens, so every opening starts on "Keep" with a fresh preview.
 */
export function DeleteSessionModal({ conversation, onCancel, onConfirm }: DeleteSessionModalProps) {
  const [preview, setPreview] = useState<Preview>({ state: 'loading' })
  const [mode, setMode] = useState<AgentVulnerabilityMode>('keep')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    fetchJson<AgentVulnerabilityPreviewResponse>(
      `/api/conversations/${conversation.id}/agent-vulnerabilities`, { signal: controller.signal }, PREVIEW_FAILED,
    ).then(
      (value) => setPreview({ state: 'ready', value }),
      (err) => {
        if (!controller.signal.aborted) setPreview({ state: 'failed', message: errorMessage(err, PREVIEW_FAILED) })
      },
    )
    return () => controller.abort()
  }, [conversation.id])

  const ready = preview.state === 'ready' ? preview.value : null
  const vulns = ready?.agentVulnerabilities
  const canDelete = ready?.canDeleteFindings === true && (vulns?.deletable ?? 0) > 0
  // A disabled or vanished option never stays chosen: what is sent is what the person can see selected.
  const chosen: AgentVulnerabilityMode = canDelete ? mode : 'keep'

  const confirm = async () => {
    setBusy(true)
    try {
      await onConfirm(chosen)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      isOpen
      onClose={busy ? () => {} : onCancel}
      title={`Delete "${conversation.title || 'New session'}"?`}
      size="default"
      footer={
        <>
          <button type="button" className="secondaryButton" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="button" className={`secondaryButton ${styles.deleteConfirm}`} onClick={() => void confirm()} disabled={busy}>
            {busy ? 'Deleting…' : 'Delete'}
          </button>
        </>
      }
    >
      <p className={styles.deleteText}>
        {ready
          ? `This deletes the chat, its attack chain (${count(ready.chain.steps, 'step', 'steps')}) and its ${count(ready.chain.findings, 'chain finding', 'chain findings')}.`
          : 'This deletes the chat and its attack chain.'}
      </p>

      {preview.state === 'loading' && (
        <div className={styles.deleteStatus} role="status">
          <Loader2 size={12} className={styles.spinner} />
          <span>Checking the vulnerabilities the agent found in this session…</span>
        </div>
      )}

      {preview.state === 'failed' && (
        <div className={styles.deleteWarning} role="alert">
          <AlertCircle size={12} />
          <span>{preview.message}. The vulnerabilities the agent found in this session will be kept.</span>
        </div>
      )}

      {vulns && vulns.total > 0 && (
        <>
          <p className={styles.deleteText}>
            The agent added {count(vulns.total, 'vulnerability', 'vulnerabilities')} to the Priority Board from this session.
          </p>
          <div className={styles.deleteChoice} role="radiogroup" aria-label="The vulnerabilities the agent found">
            <label className={styles.deleteOption}>
              <input type="radio" name="agent-vulnerabilities" checked={chosen === 'keep'} onChange={() => setMode('keep')} disabled={busy} />
              <span className={styles.deleteOptionBody}>
                <span>Keep the {count(vulns.total, 'vulnerability', 'vulnerabilities')} the agent found (recommended)</span>
                <span className={styles.deleteHint}>They stay on the board, attached to their hosts. Only the chat evidence is removed.</span>
              </span>
            </label>
            <label className={`${styles.deleteOption} ${canDelete ? '' : styles.deleteOptionDisabled}`}>
              <input
                type="radio"
                name="agent-vulnerabilities"
                checked={chosen === 'delete'}
                onChange={() => setMode('delete')}
                disabled={!canDelete || busy}
              />
              <span className={styles.deleteOptionBody}>
                <span>Also delete the ones found only in this session</span>
                {!ready?.canDeleteFindings ? (
                  <span className={styles.deleteHint}>Only a project manager can delete findings.</span>
                ) : (
                  <>
                    <span className={styles.deleteHint}>
                      {vulns.deletable > 0 ? `${vulns.deletable} will be deleted.` : 'None can be deleted.'}
                    </span>
                    {vulns.shared > 0 && (
                      <span className={styles.deleteHint}>
                        {count(vulns.shared, 'is', 'are')} kept: another session also found {itOrThem(vulns.shared)}.
                      </span>
                    )}
                    {vulns.protected > 0 && (
                      <span className={styles.deleteHint}>
                        {count(vulns.protected, 'is', 'are')} kept: a person recorded a verdict, a mute or a fix item on {itOrThem(vulns.protected)}.
                      </span>
                    )}
                    {vulns.rows.length > 0 && (
                      <details className={styles.deleteList}>
                        <summary>Show the {vulns.deletable}</summary>
                        <ul>
                          {vulns.rows.map((row) => (
                            <li key={row.id}>
                              {row.name || row.id}
                              {row.severity ? ` · ${row.severity}` : ''}
                              {row.host ? ` · ${row.host}` : ''}
                            </li>
                          ))}
                          {vulns.deletable > vulns.rows.length && <li>and {vulns.deletable - vulns.rows.length} more</li>}
                        </ul>
                      </details>
                    )}
                  </>
                )}
              </span>
            </label>
          </div>
        </>
      )}
    </Modal>
  )
}
