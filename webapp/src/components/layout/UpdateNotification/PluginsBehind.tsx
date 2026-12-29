'use client'

import { useState, type ReactNode } from 'react'
import { AccessKeyDialog } from '@/components/corePlugins/access/AccessKeyDialog'
import { useCoreState, useUpdateFollow } from '@/components/corePlugins/client'
import { staysBehindText, updateWithout } from '@/components/corePlugins/updateText'
import { useOptionalAuth } from '@/providers/AuthProvider'
import styles from './UpdateNotification.module.css'

interface PluginsBehindProps {
  /** How to update, for everyone whose plugins follow. */
  children: ReactNode
  command: (command: string) => ReactNode
}

/**
 * The update command, for Root with a Core plugin that the new RedAmon would leave behind: why, what
 * brings it along, and the update that goes on without it. The plain command would be refused then.
 */
export function PluginsBehind({ children, command }: PluginsBehindProps) {
  const user = useOptionalAuth()?.user
  const plugins = useCoreState()?.plugins ?? []
  const asked = user?.accountType === 'root' && user.rbac?.root?.confirmed === true && plugins.length > 0
  const { data, isLoading, isFetching, refetch } = useUpdateFollow(asked)
  const [renewing, setRenewing] = useState<{ pluginId: string; displayName: string } | null>(null)
  const behind = data?.staysBehind ?? []
  if (!asked || !data?.target || behind.length === 0) {
    return <>{isLoading && <p className={styles.updateLabel} role="status">Checking whether your plugins support the new version…</p>}{children}</>
  }
  const { target } = data
  const one = behind.length === 1
  return (
    <>
      <ul className={styles.behind} aria-label="Plugins that the new version leaves behind">
        {behind.map((p) => (
          <li key={p.pluginId}>
            <span>{staysBehindText(p, target)}</span>
            {p.why === 'access_ended' && <button type="button" className="textButton" onClick={() => setRenewing(p)}>Paste a new access key</button>}
          </li>
        ))}
      </ul>
      {behind.some((p) => p.why !== 'access_ended') && (
        <div>
          <button type="button" className="secondaryButton" disabled={isFetching} onClick={() => void refetch()}>{isFetching ? 'Checking…' : 'Try again'}</button>
        </div>
      )}
      <p className={styles.updateLabel}>Or update without {one ? 'it' : 'them'}, with this command in your terminal:</p>
      {command(updateWithout(behind.map((p) => p.pluginId)))}
      <p className={styles.updateLabel}>
        {one
          ? `This removes the plugin and keeps its data; you can reinstall it when a version for RedAmon ${target} exists.`
          : `This removes the plugins and keeps their data; you can reinstall them when versions for RedAmon ${target} exist.`}
      </p>
      {renewing && <AccessKeyDialog plugin={{ ...renewing, runtime: 'core' }} onClose={() => setRenewing(null)} />}
    </>
  )
}
