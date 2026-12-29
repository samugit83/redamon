'use client'

import Link from 'next/link'
import { useEffect, useState } from 'react'
import { Menu } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { PluginBadges } from '@/components/plugins/PluginBadge'
import { ApiError, errorMessage, fetchJson } from '@/lib/apiError'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import type { DocsListing, DocsPage, DocsPageEntry } from '@/lib/corePlugins/docs/store'
import { DocsMarkdown } from './DocsMarkdown'
import styles from './docs.module.css'

const read = <T,>(path: string) => fetchJson<T>(`/api/plugin-docs/${path}`, { cache: 'no-store' }, 'The documentation could not be loaded')
const missing = (error: unknown) => error instanceof ApiError && error.status === 404

/** The heading an address names. Anyone can write one that is no encoded text. */
function headingOf(hash: string): string {
  try {
    return decodeURI(hash.slice(1))
  } catch {
    return hash.slice(1)
  }
}

/** The docs of a Core plugin, read inside RedAmon: `page` is null for the plugin's own first page. */
export function DocsViewer({ pluginId, page }: { pluginId: string; page: string | null }) {
  const listing = useQuery({ queryKey: ['plugin-docs', pluginId], queryFn: () => read<DocsListing>(encodeURIComponent(pluginId)) })
  const name = page ?? listing.data?.home ?? null
  const entry = listing.data?.pages.find((p) => p.name === name)
  const content = useQuery({
    queryKey: ['plugin-docs', pluginId, name],
    queryFn: () => read<DocsPage>(`${encodeURIComponent(pluginId)}/pages/${encodeURIComponent(name!)}`),
    enabled: entry !== undefined,
  })
  const [menuOpen, setMenuOpen] = useState(false)
  const shown = content.data?.name

  // The heading in the address is there only once the page is.
  useEffect(() => {
    const anchor = headingOf(window.location.hash)
    if (shown && anchor) document.getElementById(anchor)?.scrollIntoView()
  }, [shown])

  if (missing(listing.error)) {
    return <Notice>This documentation belongs to a plugin that isn&apos;t installed on this RedAmon.</Notice>
  }
  if (listing.error) return <Notice retry={() => void listing.refetch()}>{errorMessage(listing.error, 'The documentation could not be loaded')}</Notice>
  if (!listing.data) return <div className={styles.page}><div className="skeleton skeletonTitle" /></div>

  const { plugin, pages, sidebar, home } = listing.data
  return (
    <div className={styles.page}>
      <div className={styles.top}>
        <button type="button" className={`secondaryButton ${styles.menuButton}`} aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>
          <Menu size={14} aria-hidden /> Pages
        </button>
        <span className={styles.name}>{plugin.displayName}</span>
        <PluginBadges runtime="core" />
        <span className={styles.version}>Docs for version {plugin.version}</span>
        <Link href="/plugins" className={styles.back}>Back to Plugins</Link>
      </div>
      <div className={styles.columns}>
        <nav className={`${styles.sidebar} ${menuOpen ? styles.sidebarOpen : ''}`} aria-label={`${plugin.displayName} pages`}>
          <DocsSidebar pluginId={pluginId} pages={pages} sidebar={sidebar} current={name} onNavigate={() => setMenuOpen(false)} />
        </nav>
        <article className={styles.article}>
          {!entry || missing(content.error) ? (
            <p>There is no such page in these docs. <Link href={pluginDocsHref(pluginId, home)}>Open the first page</Link>.</p>
          ) : content.error ? (
            <p>{errorMessage(content.error, 'The page could not be loaded')}{' '}
              <button type="button" className="textButton" onClick={() => void content.refetch()}>Try again</button></p>
          ) : content.data ? (
            <DocsMarkdown pluginId={pluginId} pages={new Set(pages.map((p) => p.name))} headings={content.data.headings}>
              {content.data.markdown}
            </DocsMarkdown>
          ) : (
            <div className="skeleton skeletonText" />
          )}
        </article>
        <OnThisPage page={entry} />
      </div>
    </div>
  )
}

function Notice({ children, retry }: { children: React.ReactNode; retry?: () => void }) {
  return (
    <div className={styles.page}>
      <div className="emptyState">
        <div className="emptyStateTitle">{children}</div>
        {retry && <button type="button" className="secondaryButton" onClick={retry}>Try again</button>}
        <Link href="/plugins">Open Plugins</Link>
      </div>
    </div>
  )
}

function OnThisPage({ page }: { page?: DocsPageEntry }) {
  const headings = page?.headings.filter((h) => h.anchor && (h.level === 2 || h.level === 3)) ?? []
  if (headings.length < 2) return null
  return (
    <aside className={styles.toc} aria-label="On this page">
      <div className={styles.tocTitle}>On this page</div>
      {headings.map((h) => <a key={h.anchor} href={`#${h.anchor}`} className={h.level === 3 ? styles.deeper : undefined}>{h.text}</a>)}
    </aside>
  )
}

interface SidebarProps {
  pluginId: string
  pages: readonly DocsPageEntry[]
  sidebar: string | null
  current: string | null
  onNavigate: () => void
}

function DocsSidebar({ pluginId, pages, sidebar, current, onNavigate }: SidebarProps) {
  const [filter, setFilter] = useState('')
  const wanted = filter.trim().toLowerCase()
  const has = (text: string) => text.toLowerCase().includes(wanted)
  const found = pages
    .map((p) => ({ ...p, headings: wanted ? p.headings.filter((h) => h.anchor && h.level > 1 && has(h.text)) : [] }))
    .filter((p) => has(p.title) || p.headings.length > 0)
  const link = (p: DocsPageEntry) => (
    <Link href={pluginDocsHref(pluginId, p.name)} aria-current={p.name === current ? 'page' : undefined} onClick={onNavigate}>{p.title}</Link>
  )
  return (
    <>
      <input type="search" className="textInput" placeholder="Find a page or heading" aria-label="Find a page or heading" value={filter} onChange={(e) => setFilter(e.target.value)} />
      {!wanted && sidebar ? (
        <DocsMarkdown pluginId={pluginId} pages={new Set(pages.map((p) => p.name))} headings={[]} current={current ?? undefined} onNavigate={onNavigate}>{sidebar}</DocsMarkdown>
      ) : found.length === 0 ? (
        <p className={styles.nothing}>Nothing found.</p>
      ) : (
        <ul>
          {found.map((p) => (
            <li key={p.name}>
              {link(p)}
              {p.headings.length > 0 && (
                <ul>
                  {p.headings.map((h) => (
                    <li key={h.anchor}><Link href={pluginDocsHref(pluginId, p.name, h.anchor)} onClick={onNavigate}>{h.text}</Link></li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  )
}
