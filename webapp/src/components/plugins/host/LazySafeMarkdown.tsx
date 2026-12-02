'use client'

import dynamic from 'next/dynamic'
import { ChunkFailed, loadChunk, type ChunkFallback } from '@/components/ui/LazyChunk/LazyChunk'

type SafeMarkdownProps = { children: string; className?: string }

/**
 * The markdown could not be loaded: the text is shown as plain text, which React escapes, so a
 * screen still reads and nothing in it is interpreted (no element, no link), with a Retry.
 */
const PlainText: ChunkFallback<SafeMarkdownProps> = ({ props, ...failed }) => (
  <div className={props.className}>
    <div style={{ whiteSpace: 'pre-wrap' }}>{props.children}</div>
    <ChunkFailed {...failed} />
  </div>
)

/**
 * SafeMarkdown as a chunk of its own (PLG-4): react-markdown and remark-gfm are fetched when a
 * plugin screen first draws a markdown node, not with every screen. The rendering and its
 * sanitization are SafeMarkdown's, unchanged.
 */
export const LazySafeMarkdown = dynamic(
  () => loadChunk(() => import('./SafeMarkdown').then((m) => m.SafeMarkdown), { label: 'the formatted text', fallback: PlainText }),
  { ssr: false },
)
