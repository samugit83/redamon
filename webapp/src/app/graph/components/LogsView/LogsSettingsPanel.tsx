'use client'

/**
 * The Logs tab's settings panel (LOGS_MANAGEMENT §7.3, §8.3): the project's Logging section, saved
 * through the project PUT exactly as the settings form saves a field. Only the changed columns go,
 * with the row's `updatedAt` as the panel read it, so a value someone else changed meanwhile is
 * refused (409) and the panel reloads the row instead of overwriting it. A change the person's
 * access does not reach is refused where it is made, in the words the settings form uses, and a
 * refusal the PUT answers anyway (a settings-risk 403) is shown in the route's own words.
 */
import { useCallback, useEffect, useMemo, useState } from 'react'
import type { Project } from '@prisma/client'
import { useQueryClient } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { useAlertModal, useToast } from '@/components/ui'
import { RefusalNotice } from '@/components/auth/ForbiddenNotice'
import { LoggingSection } from '@/components/projects/ProjectForm/sections/LoggingSection'
import { ApiError, toApiError } from '@/lib/apiError'
import { PROJECT_READ_FAILED, fetchProjectRow } from '@/hooks/useProjectRow'
import type { MyAccess } from '@/lib/authz/projectAccess'
import { STALE_FIELD_NOTICE, saveProjectFields } from '@/lib/projectFieldSave'
import { announceProjectWrite, versionOf } from '@/lib/projectVersion'
import { sameValue } from '@/lib/reconSettings/roeParse'
import { fieldChangeRefusal } from '@/lib/settingsFieldAccess'
import { useProjectAccess, useRefusalCheck } from '@/hooks/useRefusal'
import styles from './LogsSettingsPanel.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>
type Row = Record<string, unknown>

const LOAD_FAILED = 'Could not load the logging settings'
const SAVE_FAILED = 'Could not save the logging settings'

interface LogsSettingsPanelProps {
  projectId: string
  onClose: () => void
}

/** The panel's words for a failed read; a reason the server gave is kept. */
function loadFailureText(err: unknown): string {
  const failure = toApiError(err, LOAD_FAILED)
  return failure.reason === PROJECT_READ_FAILED ? new ApiError({ ...failure, reason: LOAD_FAILED }).message : failure.message
}

export function LogsSettingsPanel({ projectId, onClose }: LogsSettingsPanelProps) {
  const toast = useToast()
  const queryClient = useQueryClient()
  // The shared project row, read now: every other reader of the project gets the answer too.
  const reloadRow = useCallback(
    () => fetchProjectRow(queryClient, projectId).then(row => row as unknown as Row).catch(() => null),
    [queryClient, projectId],
  )
  const { dangerConfirm } = useAlertModal()
  const headerAccess = useProjectAccess(projectId)
  const refusalOf = useRefusalCheck()

  const [stored, setStored] = useState<Row | null>(null)
  const [version, setVersion] = useState<string | null>(null)
  const [draft, setDraft] = useState<Row>({})
  const [loadError, setLoadError] = useState<string | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [reloadToken, setReloadToken] = useState(0)
  // A number box holds an edit the section writes only when the box is left (LoggingSection), so
  // Save stays enabled while one has focus: pressing it leaves the box, which writes the edit first.
  const [editingNumber, setEditingNumber] = useState(false)

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        // Read now as the panel opens, as the edit it holds starts from it.
        const row = await fetchProjectRow(queryClient, projectId) as unknown as Row
        if (cancelled) return
        setStored(row)
        setVersion(versionOf(row.updatedAt))
        setDraft({})
        setLoadError(null)
      } catch (err) {
        if (!cancelled) setLoadError(loadFailureText(err))
      }
    }
    void load()
    return () => { cancelled = true }
  }, [projectId, reloadToken, queryClient])

  // The header's copy is fresher (the stale-access poll); the row's own answers until it exists.
  const access: MyAccess | null = headerAccess ?? (stored?.myAccess as MyAccess | undefined) ?? null
  const refusal = refusalOf('project:settings', access)
  const readOnly = refusal !== null

  const current = useMemo(() => ({ ...(stored ?? {}), ...draft }), [stored, draft])
  const changed = useMemo(
    () => Object.fromEntries(Object.entries(draft).filter(([k, v]) => !sameValue(stored?.[k], v))),
    [stored, draft],
  )
  const dirty = Object.keys(changed).length > 0

  const updateField = useCallback(<K extends keyof FormData>(key: K, value: FormData[K]) => {
    if (readOnly || !stored) return
    const refused = fieldChangeRefusal(stored, current, { [key]: value }, access)
    if (refused) {
      toast.warning(refused.text, 'Not changed')
      return
    }
    setSaveError(null)
    setDraft(prev => ({ ...prev, [key]: value }))
  }, [readOnly, stored, current, access, toast])

  const adopt = (row: Row | null, fallbackVersion: string | null) => {
    if (row) setStored(prev => ({ ...(prev ?? {}), ...row }))
    setVersion(versionOf(row?.updatedAt) ?? fallbackVersion)
    setDraft({})
  }

  const save = async () => {
    if (!dirty || readOnly || saving) return
    setSaving(true)
    setSaveError(null)
    try {
      const saved = await saveProjectFields(projectId, changed, version, SAVE_FAILED)
      if (!saved.ok) {
        toast.warning(STALE_FIELD_NOTICE)
        const row = await reloadRow()
        if (row) adopt(row, null)
        else setReloadToken(t => t + 1)
        return
      }
      adopt(saved.row ?? changed, saved.version ?? version)
      // The graph header saves with the summary's version: unannounced, its next save is refused as stale.
      announceProjectWrite(projectId, saved.version, saved.row)
      toast.success('Logging settings saved.')
    } catch (err) {
      const error = toApiError(err, SAVE_FAILED)
      setSaveError(error.message)
      // The row was written and only a step after the write failed: read it back, or the next
      // save would be refused as stale.
      if (err instanceof ApiError && err.body?.stage === 'after_write') {
        const row = await reloadRow()
        if (row) {
          adopt(row, null)
          announceProjectWrite(projectId, row.updatedAt, row)
        }
      }
    } finally {
      setSaving(false)
    }
  }

  const close = async () => {
    if (dirty && !(await dangerConfirm('Your changes to the logging settings are not saved.', 'Discard changes?', { confirmLabel: 'Discard' }))) return
    onClose()
  }

  return (
    <section className={styles.panel} role="region" aria-label="Logging settings">
      <div className={styles.header}>
        <h2 className={styles.title}>Logging settings</h2>
        <div className={styles.actions}>
          {!readOnly && stored && (
            <>
              <button type="button" className="secondaryButton" disabled={!dirty || saving} onClick={() => setDraft({})}>
                Discard
              </button>
              <button type="button" className="primaryButton" disabled={(!dirty && !editingNumber) || saving} onClick={() => { void save() }}>
                {saving ? 'Saving…' : 'Save'}
              </button>
            </>
          )}
          <button type="button" className={styles.close} aria-label="Close the logging settings" title="Close" onClick={() => { void close() }}>
            <X size={14} />
          </button>
        </div>
      </div>

      {refusal && <RefusalNotice refusal={refusal} className={styles.notice} />}
      {saveError && <div className={styles.error} role="alert">{saveError}</div>}

      <div
        className={styles.body}
        onFocus={(e) => setEditingNumber(e.target instanceof HTMLInputElement && e.target.type === 'number')}
        onBlur={() => setEditingNumber(false)}
      >
        {loadError ? (
          <div className={styles.error} role="alert">
            <span>{loadError}</span>
            <button type="button" className="secondaryButton" onClick={() => setReloadToken(t => t + 1)}>Retry</button>
          </div>
        ) : !stored ? (
          <div className={styles.placeholder}>Loading the logging settings…</div>
        ) : (
          <LoggingSection data={current as unknown as FormData} updateField={updateField} readOnly={readOnly} />
        )}
      </div>
    </section>
  )
}
