'use client'

import type { MouseEvent } from 'react'
import { BookOpen, type LucideIcon } from 'lucide-react'
import { isPluginDocsHref } from '@/lib/corePlugins/docs/href'
import { getWikiUrl } from './wiki-links'
import styles from './WikiInfoButton.module.css'

interface WikiInfoButtonProps {
  /** Wiki key (PAGE_WIKI / TOOL_WIKI / SECTION_WIKI), a fully-qualified https URL, or a page of an installed plugin's docs. */
  target: string
  /** Optional label rendered next to the icon. */
  label?: string
  /** Override the tooltip; defaults to "View wiki documentation". */
  title?: string
  /** Icon size (px). */
  size?: number
  /** Extra class names. */
  className?: string
  /** Stop click propagation so collapsible section headers don't toggle. */
  stopPropagation?: boolean
  /** Swap the book icon when a section links more than one kind of page (e.g. an API reference). */
  icon?: LucideIcon
}

export function WikiInfoButton({
  target,
  label,
  title = 'View wiki documentation',
  size = 13,
  className,
  stopPropagation = true,
  icon: Icon = BookOpen,
}: WikiInfoButtonProps) {
  const href = target.startsWith('http') || isPluginDocsHref(target) ? target : getWikiUrl(target)
  if (!href) return null

  const handleClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (stopPropagation) e.stopPropagation()
  }

  const cls = [styles.button, !label ? styles.iconOnly : '', className]
    .filter(Boolean)
    .join(' ')

  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={cls}
      title={title}
      aria-label={title}
      onClick={handleClick}
    >
      <Icon size={size} />
      {label && <span className={styles.label}>{label}</span>}
    </a>
  )
}
