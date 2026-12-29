'use client'

import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { CoreOperationView, OperationNow } from '@/lib/corePlugins/operation'
import { readOperationNow, runOperation, useReloadPlugins } from '../client'
import { ConfirmAsRoot } from './ConfirmAsRoot'
import styles from './manage.module.css'

const POLL_MS = 3000
const DOING: Record<string, string> = {
  install: 'Installing', update: 'Updating', remove: 'Removing', remove_and_delete_data: 'Removing with its data',
}
export const doing = (operation: string) => DOING[operation] ?? 'Working on it'

/** This page's code belongs to the RedAmon that was here before the operation. A name of its own, for the tests. */
export const reopenPage = { now: () => window.location.reload() }

/**
 * Null when it did what was asked: RedAmon now runs with that version, or without the plugin. Otherwise
 * why not. RedAmon may have come back as it was before, which only what is installed now tells.
 */
export function failureOf({ operation, version, startedAt }: CoreOperationView, { ended, installedVersion }: OperationNow): string | null {
  const removal = operation === 'remove' || operation === 'remove_and_delete_data'
  if (installedVersion === (removal ? null : version)) return null
  // The report of an earlier operation says nothing about this one.
  const own = ended && new Date(ended.startedAt) >= new Date(startedAt) ? ended : null
  if (own?.ok) return 'The updater finished, but RedAmon does not run that way yet. Run ./redamon.sh up on the server.'
  return own?.reason ?? 'It ended before it was done. What was installed before is still installed.'
}

interface OperationProgressProps {
  pluginId: string
  displayName: string
  operation: CoreOperationView
  /** Told when it failed, by the time it started. */
  onFailure?: (startedAt: number) => void
}

/**
 * An operation under way. The webapp itself restarts in the middle of it, so a read that gets no answer
 * is a part of the operation, not its end: the panel goes on asking, and opens the page again at the end.
 */
export function OperationProgress({ pluginId, displayName, operation, onFailure }: OperationProgressProps) {
  const [givingUp, setGivingUp] = useState(false)
  const [gaveUp, setGaveUp] = useState(false)
  const reload = useReloadPlugins()
  const { data, error } = useQuery({
    queryKey: ['core-plugins', 'operation', pluginId], queryFn: () => readOperationNow(pluginId), refetchInterval: POLL_MS, retry: false, gcTime: 0,
  })
  const now = data ? data.current : operation
  const over = data !== undefined && data.current === null && !error
  const failure = over ? failureOf(operation, data) : null
  const done = over && failure === null
  const failed = failure !== null
  const startedAt = new Date(operation.startedAt).getTime()
  useEffect(() => { if (failed) onFailure?.(startedAt) }, [failed, onFailure, startedAt])
  const reopened = useRef(false)
  useEffect(() => {
    if (!done || reopened.current) return
    reopened.current = true
    reopenPage.now()
  }, [done])

  if (gaveUp) return <div className={styles.progress} role="status">Given up.</div>
  if (failure) {
    return (
      <div className={styles.refused} role="alert">
        {doing(operation.operation)} failed: {failure}{' '}
        <button type="button" className="textButton" onClick={() => void reload()}>Close</button>
      </div>
    )
  }
  if (done || !now) return <div className={styles.progress} role="status">Done. Opening the page again…</div>
  const waits = now.state === 'waiting' || now.state === 'stuck'
  return (
    <div className={styles.progress} role="status">
      <span className="spinner spinnerSmall" aria-hidden />
      <div className={styles.progressBody}>
        <strong>{doing(now.operation)}{now.version ? ` ${now.version}` : ''}</strong>
        <span>{error ? 'RedAmon is restarting. This page connects again by itself.' : stepText(now)}</span>
        {waits && !error && (
          <button type="button" className="textButton" onClick={() => setGivingUp(true)}>Give up on it…</button>
        )}
      </div>
      {givingUp && (
        <ConfirmAsRoot
          title={`Give up on ${displayName}`} confirmLabel="Give up" size="small" onClose={() => setGivingUp(false)}
          onConfirm={async (password) => { await runOperation(pluginId, 'give-up', {}, password); setGaveUp(true); await reload() }}
        >
          <p>What was prepared is thrown away. What is installed stays as it is.</p>
        </ConfirmAsRoot>
      )}
    </div>
  )
}

function stepText({ state, step, placed }: CoreOperationView): string {
  if (placed) return 'Put in place by the update of RedAmon. Run ./redamon.sh update on the server to the end.'
  if (state === 'preparing') return 'Downloading and checking the package…'
  if (state === 'waiting') return 'Waiting for the updater. If nothing happens, run ./redamon.sh core-plugin apply on the server.'
  if (state === 'stuck') return 'The updater has said nothing for 30 minutes. Look at its log on the server: docker compose logs core-updater.'
  return step ? `${step[0].toUpperCase()}${step.slice(1)}…` : 'At work…'
}
