import { Puzzle } from 'lucide-react'
import styles from './plugins.module.css'

/** Which kind of plugin it is and whether it needs an access key, on every card and docs page. */
export function PluginBadges({ runtime, access }: { runtime: 'core' | 'sandboxed'; access?: 'public' | 'private' }) {
  return (
    <>
      <span
        className={`${styles.badge} ${runtime === 'core' ? styles.coreBadge : ''}`}
        title={runtime === 'core' ? 'Runs as a part of RedAmon, with full access to this server' : 'Runs apart from RedAmon, with only the permissions it was given'}
      >
        {runtime === 'core' ? 'Core' : 'Sandboxed'}
      </span>
      {access && (
        <span className={styles.badge} title={access === 'private' ? 'Needs an access key' : 'Open to everyone'}>
          {access === 'private' ? 'Private' : 'Public'}
        </span>
      )}
    </>
  )
}

/** Marks what a RedAmon plugin contributes, so it is never mistaken for core UI (or for MCP Tool Plugins). */
export function PluginBadge({ label = 'Plugin' }: { label?: string }) {
  return (
    <span className={styles.badge} title="RedAmon plugin">
      <Puzzle size={10} aria-hidden />
      {label}
    </span>
  )
}
