'use client'

import type { CoreCard } from '@/lib/corePlugins/cardModel'
import { useNoticeMark, useReloadPlugins } from '../client'
import { StartHere } from './CoreCard'
import styles from './manage.module.css'

/** After an installation, for Root: where to begin. Either answer is kept, and it never comes back, nor after an update or a reinstall. */
export function InstalledPanel({ card }: { card: CoreCard }) {
  const mark = useNoticeMark()
  const reload = useReloadPlugins()
  return (
    <div className={styles.progress} role="status">
      <div className={styles.progressBody}><strong>{card.displayName} is installed.</strong></div>
      <StartHere pluginId={card.id} page={card.root!.startHere!} className="primaryButton">Open Getting Started</StartHere>
      <button type="button" className="textButton" onClick={() => void mark(card.id, 'getting_started').then(reload)}>Later</button>
    </div>
  )
}
