'use client'

import { BookOpen, Puzzle } from 'lucide-react'
import { useCoreState } from '@/components/corePlugins/client'
import { Menu, MenuLink } from '@/components/ui'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import styles from './GlobalHeader.module.css'

const WIKI = 'https://github.com/samugit83/redamon/wiki'

/**
 * The header's book: the wiki, and a menu only once a Core plugin with docs of its own is installed.
 * The docs open in a new tab like the wiki, so a form being filled in is not lost.
 */
export function DocsMenu() {
  const documented = useCoreState()?.plugins.filter((p) => p.docs) ?? []
  if (documented.length === 0) {
    return (
      <a href={WIKI} target="_blank" rel="noopener noreferrer" className={styles.helpLink} title="Wiki Documentation">
        <BookOpen size={17} />
      </a>
    )
  }
  return (
    <Menu align="right" ariaLabel="Documentation" trigger={<span className={styles.helpLink}><BookOpen size={17} /></span>}>
      <MenuLink href={WIKI} icon={<BookOpen size={14} />}>RedAmon docs</MenuLink>
      {documented.map((p) => <MenuLink key={p.id} href={pluginDocsHref(p.id)} icon={<Puzzle size={14} />}>{p.displayName}</MenuLink>)}
    </Menu>
  )
}
