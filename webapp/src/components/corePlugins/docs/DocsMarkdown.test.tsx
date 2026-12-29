import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { parsePage } from '@/lib/corePlugins/docs/parse'
import { DocsMarkdown } from './DocsMarkdown'

afterEach(cleanup)

function show(raw: string) {
  const { markdown, headings } = parsePage('Home', raw)
  return render(<DocsMarkdown pluginId="example-core-plugin" pages={new Set(['Home', 'Next-Page'])} headings={headings}>{markdown}</DocsMarkdown>).container
}

describe('HTML in a page', () => {
  it('is text', () => {
    const page = show('<script>alert(1)</script>\n\nBefore <img src=x onerror=alert(1)> after <b>bold</b>\n\n<iframe src="https://evil.example"></iframe>')
    expect(page.querySelectorAll('script, img, iframe, b')).toHaveLength(0)
    expect(page.textContent).toContain('<script>alert(1)</script>')
    expect(page.textContent).toContain('<img src=x onerror=alert(1)>')
  })
})

describe('links', () => {
  it('to a page and to a heading stay in the viewer', () => {
    show('[one](Next-Page) [two](Next-Page#part) [three](#here)')
    const at = (name: string) => screen.getByRole('link', { name })
    expect(at('one').getAttribute('href')).toBe('/plugin-docs/example-core-plugin/Next-Page')
    expect(at('two').getAttribute('href')).toBe('/plugin-docs/example-core-plugin/Next-Page#part')
    expect(at('three').getAttribute('href')).toBe('#here')
    expect(at('one').getAttribute('target')).toBeNull()
  })

  it('to the web open in a new tab that learns nothing of this one', () => {
    show('[site](https://example.com/a?b=c)')
    const link = screen.getByRole('link', { name: 'site' })
    expect([link.getAttribute('href'), link.getAttribute('target'), link.getAttribute('rel')]).toEqual(['https://example.com/a?b=c', '_blank', 'noopener noreferrer'])
  })

  it.each([
    'javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<script>alert(1)</script>', 'vbscript:x', 'http://example.com',
    '//evil.example/x', '/settings', '../../settings', 'No-Such-Page', 'Next-Page/../../settings', 'mailto:someone@example.com', '#', 'https://',
  ])('to %s are only text', (href) => {
    const page = show(`[label](<${href}>) and [other][ref]\n\n[ref]: <${href}>`)
    expect(page.querySelectorAll('a')).toHaveLength(0)
    expect(page.textContent).toContain('label')
  })
})

describe('images', () => {
  it('are the plugin\'s own files', () => {
    const page = show('![A square](images/example.png)')
    expect(page.querySelector('img')?.getAttribute('src')).toBe('/api/plugin-docs/example-core-plugin/images/example.png')
    expect(page.querySelector('img')?.getAttribute('alt')).toBe('A square')
  })

  it('of another host are never loaded: they are a link', () => {
    const page = show('![tracker](https://evil.example/pixel.png)')
    expect(page.querySelector('img')).toBeNull()
    expect(screen.getByRole('link', { name: 'tracker' }).getAttribute('href')).toBe('https://evil.example/pixel.png')
  })

  it.each(['images/../../secret.png', '/logo.png', 'data:image/png;base64,AAAA', 'images/a/b.png', 'http://example.com/a.png'])('at %s are only their text', (src) => {
    const page = show(`![what it was](<${src}>)`)
    expect(page.querySelectorAll('img, a')).toHaveLength(0)
    expect(page.textContent).toBe('what it was')
  })
})

it('a heading has the anchor that AI Navigator cites, also when its text is repeated or stands in code', () => {
  const page = show('# Setup\n\n```\n# Setup\n```\n\n## Use `it`\n\n## Setup\n\n##### Deep\n')
  expect([...page.querySelectorAll('h1, h2, h5')].map((h) => [h.id, h.textContent])).toEqual([['setup', 'Setup'], ['use-it', 'Use it'], ['setup-1', 'Setup'], ['', 'Deep']])
})
