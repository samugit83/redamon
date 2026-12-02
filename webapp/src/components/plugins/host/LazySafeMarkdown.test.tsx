/**
 * A plugin screen's markdown is a lazy chunk (PLG-4) with SafeMarkdown's sanitization unchanged:
 * once loaded it renders and still drops raw HTML, images and off-allowlist links.
 *
 * Run: npx vitest run --no-file-parallelism src/components/plugins/host/LazySafeMarkdown.test.tsx
 */
import { describe, test, expect, afterEach } from 'vitest'
import { render, cleanup, screen } from '@testing-library/react'
import { LazySafeMarkdown } from './LazySafeMarkdown'

afterEach(() => cleanup())

describe('LazySafeMarkdown', () => {
  test('renders the markdown once loaded, as SafeMarkdown does', async () => {
    const { container } = render(
      <LazySafeMarkdown className="md">{'**bold** <img src="nope" onerror="window.__pwned = 1"> [docs](https://example.com)'}</LazySafeMarkdown>,
    )
    expect((await screen.findByText('bold')).tagName).toBe('STRONG')
    expect(container.querySelector('.md')).not.toBeNull()
    expect(container.querySelector('img')).toBeNull()
    expect(container.innerHTML).not.toContain('onerror')
    expect(screen.getByRole('link', { name: 'docs' }).getAttribute('href')).toMatch(/^\/plugins\/external-link\?url=/)
  })
})
