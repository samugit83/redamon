'use client'

import { useId, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { errorMessage } from '@/lib/apiError'
import type { Owns } from '@/lib/corePlugins/owns'
import { readRemovalPlan, runOperation, useReloadPlugins } from '../client'
import { ConfirmAsRoot } from './ConfirmAsRoot'
import styles from './manage.module.css'

/** What `owns` names, one line for each kind of thing. */
export function ownedInWords(owns: Owns): string[] {
  const line = (what: string, names: readonly string[] = []) => (names.length > 0 ? [`${what}: ${names.join(', ')}`] : [])
  return [
    ...line('In every project, the graph nodes', owns.graphLabels),
    ...line('In every project, the files under', owns.paths?.map((p) => p.replace('{project}', '<project>'))),
    ...line('In every project, the logs', owns.logGroups),
    ...line('The database tables', owns.models),
    ...line('Put back to their defaults, the values of', owns.columnResets?.map((r) => `${r.model}.${r.column}`)),
    ...line('The Docker volumes', owns.volumes),
  ]
}

interface RemoveDialogProps {
  pluginId: string
  displayName: string
  deleteData: boolean
  /** The plugin is gone already, and only what it kept is left. */
  dataOnly?: boolean
  onStarted: () => void
  onClose: () => void
}

/** The two ways to take a Core plugin off this RedAmon. Deleting its data takes the typed id besides Root's password. */
export function RemoveDialog({ pluginId, displayName, deleteData, dataOnly = false, onStarted, onClose }: RemoveDialogProps) {
  const [typed, setTyped] = useState('')
  const field = useId()
  const reload = useReloadPlugins()
  const plan = useQuery({ queryKey: ['core-plugins', 'removal-plan', pluginId], queryFn: () => readRemovalPlan(pluginId), retry: false, staleTime: 0, gcTime: 0 })
  const owned = plan.data ? ownedInWords(plan.data.owns) : []
  const blocked = plan.data?.refusal ?? null

  const remove = async (password: string) => {
    await runOperation(pluginId, 'remove', deleteData ? { deleteData: true, typedId: typed } : { deleteData: false }, password)
    await reload()
    onStarted()
  }
  const title = dataOnly ? `Delete the data of ${displayName}` : deleteData ? `Remove ${displayName} and delete its data` : `Remove ${displayName}`
  return (
    <ConfirmAsRoot
      title={title} danger confirmLabel={dataOnly ? 'Delete its data' : deleteData ? 'Remove and delete its data' : 'Remove plugin'}
      ready={plan.data !== undefined && blocked === null && (!deleteData || typed === pluginId)} onConfirm={remove} onClose={onClose}
    >
      {plan.isPending && <p role="status">Reading what this does…</p>}
      {plan.error && <div className={styles.refused} role="alert">{errorMessage(plan.error, 'What this does could not be read')}</div>}
      {blocked && (
        <div className={styles.warning} role="alert">
          {blocked.message}{' '}
          <button type="button" className="textButton" onClick={() => void plan.refetch()}>Check again</button>
        </div>
      )}
      {deleteData ? (
        <>
          <p>
            {dataOnly ? 'What the plugin left here is deleted.' : 'The plugin goes, and so does everything it stored.'}
            {' '}<strong>This can&apos;t be undone.</strong> Save what you want to keep first, for example with the export of each project.
          </p>
          {plan.data && (owned.length > 0
            ? <div>Deleted, for every user: <ul>{owned.map((l) => <li key={l}>{l}</li>)}</ul></div>
            : <p>It names no data of its own. Its stored access key is deleted.</p>)}
          {owned.length > 0 && <p>Its stored access key is deleted too, unless another plugin uses it.</p>}
          <div className={styles.field}>
            <label className="formLabel" htmlFor={field}>Type {pluginId} to confirm</label>
            <input id={field} className="formInput" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
          </div>
        </>
      ) : (
        <p>
          Its screens, tools and scan steps go for everyone. Everything it stored stays, its access key too, and is there again when you
          install it again.
        </p>
      )}
      <p className={styles.muted}>RedAmon rebuilds without the plugin and restarts. Nobody can start work until it is done, usually within 20 minutes.</p>
    </ConfirmAsRoot>
  )
}
