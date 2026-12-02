/**
 * The markdown chunk fails to load (a tab left open across an update): the screen shows the text as
 * plain text, interpreted as nothing (no element, no link, no image), with a Retry, instead of
 * throwing to the screen's error boundary. In its own file: next/dynamic keeps the first load's
 * result for the module's life.
 *
 * Run: npx vitest run --no-file-parallelism src/components/plugins/host/LazySafeMarkdown.chunkError.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, cleanup, screen, act } from '@testing-library/react'

vi.mock('./SafeMarkdown', () => {
  throw Object.assign(new Error('Loading chunk 9 failed'), { name: 'ChunkLoadError' })
})

import { LazySafeMarkdown } from './LazySafeMarkdown'

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('LazySafeMarkdown when its chunk cannot load', () => {
  test('the text shows as plain text, with Retry', async () => {
    const text = '**bold** <img src="nope" onerror="window.__pwned = 1"> [docs](https://example.com)'
    const { container } = render(<LazySafeMarkdown className="md">{text}</LazySafeMarkdown>)
    // The loader tries twice more (1 s, then 2 s) before it gives up.
    await act(async () => { await vi.advanceTimersByTimeAsync(4_000) })

    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument()
    expect(container.querySelector('.md')?.textContent).toContain(text)
    expect(container.querySelector('strong, img, a')).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
  })
})
