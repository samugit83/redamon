/** The book beside a heading: where each kind of target leads, and no button for a key nobody knows. */
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import { WikiInfoButton } from './WikiInfoButton'

afterEach(cleanup)

it.each([
  ['a wiki key', 'plugins', /^https:\/\/github\.com\/samugit83\/redamon\/wiki\//],
  ['a whole address', 'https://example.com/page', /^https:\/\/example\.com\/page$/],
  ["a page of a plugin's docs", pluginDocsHref('example', 'Usage', 'start'), /^\/plugin-docs\/example\/Usage#start$/],
])('%s opens in a new tab', (_what, target, href) => {
  render(<WikiInfoButton target={target} title="Help" />)
  const link = screen.getByRole('link', { name: 'Help' })
  expect(link.getAttribute('href')).toMatch(href)
  expect([link.getAttribute('target'), link.getAttribute('rel')]).toEqual(['_blank', 'noopener noreferrer'])
})

it('a target nobody knows shows nothing', () => {
  render(<WikiInfoButton target="no-such-page" />)
  expect(screen.queryByRole('link')).toBeNull()
})
