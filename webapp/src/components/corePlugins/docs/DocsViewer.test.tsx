import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { parsePage } from '@/lib/corePlugins/docs/parse'
import { DocsViewer } from './DocsViewer'

const TEXTS: Record<string, string> = {
  Home: '# Welcome\n\nStart [here](Guide#second-step).',
  Guide: '# The guide\n\n## First step\n\n## Second step\n',
  Unlisted: '# Not in the sidebar\n',
}
const PLUGIN = { id: 'example-core-plugin', version: '1.2.0', displayName: 'Example' }
const pages = Object.entries(TEXTS).map(([name, raw]) => ({ name, ...parsePage(name, raw) }))
let answers: Record<string, () => Response>
let asked: string[]

beforeEach(() => {
  asked = []
  answers = {
    '/api/plugin-docs/example-core-plugin': () => Response.json({ plugin: PLUGIN, home: 'Home', pages: pages.map(({ name, title, headings }) => ({ name, title, headings })), sidebar: '- [Welcome](Home)\n- [Guide](Guide)\n' }),
    ...Object.fromEntries(pages.map((p) => [`/api/plugin-docs/example-core-plugin/pages/${p.name}`, () => Response.json(p)])),
  }
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    asked.push(url)
    return answers[url]?.() ?? Response.json({ error: 'Not found' }, { status: 404 })
  }))
  Element.prototype.scrollIntoView = vi.fn()
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.location.hash = ''
})

const show = (page: string | null, pluginId = PLUGIN.id) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <DocsViewer pluginId={pluginId} page={page} />
  </QueryClientProvider>,
)

it('opens on the first page of the plugin, marked in the plugin\'s own menu', async () => {
  show(null)
  expect(await screen.findByRole('heading', { name: 'Welcome' })).toBeTruthy()
  expect(screen.getByText('Docs for version 1.2.0')).toBeTruthy()
  const menu = within(screen.getByRole('navigation', { name: 'Example pages' }))
  expect(menu.getAllByRole('link').map((l) => [l.textContent, l.getAttribute('href'), l.getAttribute('aria-current')])).toEqual([
    ['Welcome', '/plugin-docs/example-core-plugin/Home', 'page'], ['Guide', '/plugin-docs/example-core-plugin/Guide', null],
  ])
})

it('goes to the heading that the address names, and lists the headings of the page', async () => {
  window.location.hash = '#second-step'
  show('Guide')
  const heading = await screen.findByRole('heading', { name: 'Second step' })
  await waitFor(() => expect(vi.mocked(Element.prototype.scrollIntoView).mock.contexts).toEqual([heading]))
  expect(within(screen.getByRole('complementary', { name: 'On this page' })).getAllByRole('link').map((l) => l.getAttribute('href'))).toEqual(['#first-step', '#second-step'])
})

it('an address that ends in no heading, or in no text at all, still shows the page', async () => {
  for (const hash of ['#nowhere', '#100%', '#%E0%A4%A']) {
    window.location.hash = hash
    show('Guide')
    expect(await screen.findByRole('heading', { name: 'Second step' })).toBeTruthy()
    cleanup()
  }
  expect(Element.prototype.scrollIntoView).not.toHaveBeenCalled()
})

it('finds a page by its title and by its headings, also one the menu leaves out', async () => {
  show(null)
  const box = await screen.findByRole('searchbox')
  const menu = within(screen.getByRole('navigation'))
  fireEvent.change(box, { target: { value: 'SECOND' } })
  expect(menu.getAllByRole('link').map((l) => l.getAttribute('href'))).toEqual(['/plugin-docs/example-core-plugin/Guide', '/plugin-docs/example-core-plugin/Guide#second-step'])
  fireEvent.change(box, { target: { value: 'sidebar' } })
  expect(menu.getAllByRole('link').map((l) => l.textContent)).toEqual(['Not in the sidebar'])
  fireEvent.change(box, { target: { value: 'zzz' } })
  expect(menu.queryAllByRole('link')).toHaveLength(0)
})

it('a page that is not in the docs is never asked for, and leads to the first one', async () => {
  show('No-Such-Page')
  expect((await screen.findByRole('link', { name: 'Open the first page' })).getAttribute('href')).toBe('/plugin-docs/example-core-plugin/Home')
  expect(asked).toEqual(['/api/plugin-docs/example-core-plugin'])
})

it('says so when the plugin is not installed, and offers another try when it could not be asked', async () => {
  show(null, 'gone-plugin')
  expect(await screen.findByText("This documentation belongs to a plugin that isn't installed on this RedAmon.")).toBeTruthy()
  cleanup()
  const real = answers['/api/plugin-docs/example-core-plugin']
  answers['/api/plugin-docs/example-core-plugin'] = () => Response.json({ error: 'Could not read the documentation' }, { status: 500 })
  show(null)
  const again = await screen.findByRole('button', { name: 'Try again' })
  answers['/api/plugin-docs/example-core-plugin'] = real
  fireEvent.click(again)
  expect(await screen.findByRole('heading', { name: 'Welcome' })).toBeTruthy()
})
