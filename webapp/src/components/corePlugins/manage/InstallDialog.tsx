'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { errorMessage, fetchJson } from '@/lib/apiError'
import type { OfferedPlugin } from '@/lib/corePlugins/addPlugin'
import { FULL_ACCESS } from '@/lib/corePlugins/copy'
import { compareSemver } from '@/lib/semver'
import { runOperation, useReloadPlugins } from '../client'
import { ConfirmAsRoot } from './ConfirmAsRoot'
import styles from './manage.module.css'

export const versionsQuery = (pluginId: string) => ({
  queryKey: ['core-plugins', 'versions', pluginId],
  queryFn: () => fetchJson<OfferedPlugin>(`/api/core-plugins/${encodeURIComponent(pluginId)}/versions`, { cache: 'no-store' }, 'Its versions could not be read'),
  staleTime: 5 * 60_000,
  retry: false,
})

/** What can be put in place of what is installed: only something newer, because going back is the command line's. */
export const newerThan = ({ versions, installedVersion }: Pick<OfferedPlugin, 'versions' | 'installedVersion'>) =>
  versions.filter((v) => installedVersion === null || compareSemver(v.version, installedVersion) > 0)

interface InstallDialogProps {
  pluginId: string
  displayName: string
  /** What Add plugin has just read; without it the plugin's own repository is asked. */
  offer?: OfferedPlugin
  onStarted: () => void
  onClose: () => void
}

/** Installs or updates a Core plugin: the version, what it means, and Root's password. */
export function InstallDialog({ pluginId, displayName, offer, onStarted, onClose }: InstallDialogProps) {
  const read = useQuery({ ...versionsQuery(pluginId), enabled: offer === undefined })
  const plugin = offer ?? read.data
  const versions = plugin ? newerThan(plugin) : []
  const [chosen, setChosen] = useState<string | null>(null)
  const version = chosen ?? versions.find((v) => v.problem === null)?.version ?? null
  const reload = useReloadPlugins()
  const update = plugin?.installedVersion != null
  const verb = update ? 'Update' : 'Install'

  const start = async (password: string) => {
    await runOperation(pluginId, update ? 'update' : 'install', { version, ...(offer && !update ? { repository: offer.repository } : {}) }, password)
    await reload()
    onStarted()
  }
  return (
    <ConfirmAsRoot title={`${verb} ${displayName}`} confirmLabel={version ? `${verb} ${version}` : verb} ready={version !== null} onConfirm={start} onClose={onClose}>
      {!update && <div className={styles.warning}>{FULL_ACCESS}</div>}
      {!plugin && !read.error && <p role="status">Asking GitHub for its versions…</p>}
      {read.error && !offer && <div className={styles.refused} role="alert">{errorMessage(read.error, 'Its versions could not be read')}</div>}
      {plugin && versions.length === 0 && (
        <p>{update ? `Version ${plugin.installedVersion} is installed, and there is no newer one.` : 'Its repository offers no version yet.'}</p>
      )}
      {versions.length > 0 && (
        <fieldset className={styles.versions}>
          <legend className="formLabel">Version{update ? `, now ${plugin!.installedVersion}` : ''}</legend>
          {versions.map((v) => (
            <label key={v.version}>
              <input type="radio" name="core-plugin-version" checked={version === v.version} disabled={v.problem !== null} onChange={() => setChosen(v.version)} />
              <span>{v.version}{v.problem && <span className={styles.muted}> {v.problem}</span>}</span>
            </label>
          ))}
        </fieldset>
      )}
      <p className={styles.muted}>RedAmon builds itself again with the plugin and restarts. Nobody can start work until it is done, usually within 20 minutes.</p>
    </ConfirmAsRoot>
  )
}
