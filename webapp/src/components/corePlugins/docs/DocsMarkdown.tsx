'use client'

import Link from 'next/link'
import ReactMarkdown, { type Components } from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { pluginDocsHref, pluginDocsImage } from '@/lib/corePlugins/docs/href'
import type { DocsHeading } from '@/lib/corePlugins/docs/parse'

interface DocsMarkdownProps {
  pluginId: string
  /** The names of the plugin's pages: a link to anything else inside the docs stays text. */
  pages: ReadonlySet<string>
  /** The page's headings with their anchors, by the line they stand on. */
  headings: readonly DocsHeading[]
  children: string
  /** The page that is open, marked among the links. */
  current?: string
  /** Called when a link to another page is followed. */
  onNavigate?: () => void
}

const IMAGE = /^images\/([A-Za-z0-9][A-Za-z0-9_.-]*)$/

function isWeb(href: string): boolean {
  try {
    return new URL(href).protocol === 'https:'
  } catch {
    return false
  }
}

/**
 * A page of a plugin's docs. HTML in it is shown as the text it is. A link opens a page of the same
 * docs, a heading, or an https address in a new tab, and an image is one of the plugin's own files:
 * anything else is text, or a link, and no other host is asked for anything.
 */
export function DocsMarkdown({ pluginId, pages, headings, children, current, onNavigate }: DocsMarkdownProps) {
  const anchors = new Map(headings.map((h) => [h.line, h.anchor]))
  const heading = (Tag: 'h1' | 'h2' | 'h3' | 'h4') =>
    function Heading({ node, children }: { node?: { position?: { start: { line: number } } }; children?: React.ReactNode }) {
      return <Tag id={anchors.get(node?.position?.start.line ?? 0) || undefined}>{children}</Tag>
    }
  const external = (href: string, children: React.ReactNode) => (
    <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>
  )
  const components: Components = {
    h1: heading('h1'), h2: heading('h2'), h3: heading('h3'), h4: heading('h4'),
    a: ({ href = '', children }) => {
      if (isWeb(href)) return external(href, children)
      const [page, anchor] = href.split('#', 2)
      if (href.startsWith('#') && anchor) return <a href={href}>{children}</a>
      if (pages.has(page)) {
        return (
          <Link href={pluginDocsHref(pluginId, page, anchor)} aria-current={page === current && !anchor ? 'page' : undefined} onClick={onNavigate}>
            {children}
          </Link>
        )
      }
      return <span>{children}</span>
    },
    img: ({ src, alt }) => {
      const address = typeof src === 'string' ? src : ''
      const file = IMAGE.exec(address)?.[1]
      if (file) return <img src={pluginDocsImage(pluginId, file)} alt={alt ?? ''} loading="lazy" />
      return isWeb(address) ? external(address, alt || address) : <span>{alt}</span>
    },
  }
  // The default would empty an address it does not trust before the rules above can read it.
  return <ReactMarkdown remarkPlugins={[remarkGfm]} urlTransform={(url) => url} components={components}>{children}</ReactMarkdown>
}
