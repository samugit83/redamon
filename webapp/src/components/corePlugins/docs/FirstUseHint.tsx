'use client'

import { X } from 'lucide-react'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import { useCoreState, useNoticeMark } from '../client'
import styles from './docs.module.css'

/** Offered until the person opens the page or closes the line; either is kept, and it never comes back. */
export function FirstUseHint({ pluginId }: { pluginId: string }) {
  const plugin = useCoreState()?.plugins.find((p) => p.id === pluginId)
  const mark = useNoticeMark()
  const page = plugin?.docs?.gettingStarted
  if (!plugin?.firstUseHint || !page) return null
  const answered = () => void mark(pluginId, 'first_use_hint')
  return (
    <p className={styles.firstUse}>
      New to {plugin.displayName}?{' '}
      <a href={pluginDocsHref(pluginId, page)} target="_blank" rel="noopener noreferrer" onClick={answered}>Read Getting Started</a>
      <button type="button" className={styles.firstUseClose} aria-label="Close" onClick={answered}><X size={14} /></button>
    </p>
  )
}
