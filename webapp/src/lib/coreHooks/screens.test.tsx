/**
 * What a plugin's screens use of the core (docs.tsx, access.tsx), through the example plugin's own
 * screens in the real slot host.
 */
import { afterEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

vi.mock('@/lib/corePlugins/index.generated', async () => ({
  CORE_PLUGINS: [{ id: 'example-core-plugin', version: '1.0.0', displayName: 'Example Core plugin' }],
  CORE_PLUGIN_ENTRIES: [{ id: 'example-core-plugin', register: (await import('@core-plugin-example/index')).default }],
}))
const push = vi.hoisted(() => vi.fn())
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }), usePathname: () => '/graph' }))

import { coreState, notice, plugin, posts, serve, show, STATE } from '@/components/corePlugins/__testing__/coreScreens'
import { CoreSlotScreen } from '@/components/coreSlots/CoreSlot'
import { pluginDocButton } from './docs'

const TAB = <CoreSlotScreen id="example-core-plugin:example-tab" projectId="p1" />
const SECTION = <CoreSlotScreen id="example-core-plugin:example-section" projectId="p1" />
const start = () => screen.findByRole('button', { name: 'Start the example job' })
const stop = () => screen.getByRole('button', { name: 'Stop it' })
const NOTICE = '/api/core-plugins/example-core-plugin/notice'

afterEach(() => { cleanup(); vi.unstubAllGlobals(); push.mockReset() })

describe('the docs of a plugin, from its own screens', () => {
  test('a button opens the page of its table in a new tab, under the plugin whose screen it is', async () => {
    serve({ [STATE]: coreState([plugin()]) })
    show(TAB)
    const book = await screen.findByRole('link', { name: 'Read about this in the plugin’s docs' })
    expect(book).toHaveAttribute('href', '/plugin-docs/example-core-plugin/Example-Feature#what-it-shows')
    expect(book).toHaveAttribute('target', '_blank')
  })

  test('a button may have a label, a tooltip of its own, and a page without a heading', async () => {
    serve({ [STATE]: coreState([plugin()]) })
    show(SECTION)
    expect(await screen.findByRole('link', { name: 'What the example feature does' })).toHaveAttribute('href', '/plugin-docs/example-core-plugin/Example-Feature')
  })

  test('a target that is not in the table does not compile, and no button works outside a slot', () => {
    const Button = pluginDocButton({ setup: { page: 'Setup' } })
    // @ts-expect-error -- no such target
    const misspelt = <Button target="setpu" />
    expect(misspelt).toBeTruthy()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() => render(<Button target="setup" />)).toThrow('only inside a screen that the plugin added to a slot')
    vi.restoreAllMocks()
  })

  test.each([['opening it', 'link', 'Read Getting Started'], ['closing it', 'button', 'Close']])('Getting Started is offered once: %s is kept', async (_how, role, name) => {
    let answered = false
    const sent = serve({ [STATE]: () => coreState([plugin({ firstUseHint: !answered })]), [NOTICE]: () => { answered = true; return { ok: true } } })
    show(TAB)
    const element = await screen.findByRole(role, { name })
    if (role === 'link') expect(element).toHaveAttribute('href', '/plugin-docs/example-core-plugin/Getting-Started')
    fireEvent.click(element)
    await waitFor(() => expect(screen.queryByText(/New to Example Core plugin/)).toBeNull())
    expect(posts(sent)).toEqual([[NOTICE, { mark: 'first_use_hint' }]])
  })
})

describe('the access of a plugin, on its own screens', () => {
  test('nothing is greyed or said while it is open, nor when the state cannot be read', async () => {
    for (const answers of [{ [STATE]: coreState([plugin()]) }, {}]) {
      serve(answers)
      show(TAB)
      expect(await start()).toBeEnabled()
      expect(stop()).toBeEnabled()
      expect(screen.queryByRole('status', { name: /^Access to/ })).toBeNull()
      cleanup()
    }
  })

  test('locked: a start is greyed with the reason on hover, what the manifest keeps available is not', async () => {
    const sent = serve({
      [STATE]: coreState([plugin({ locked: true })], [notice({ state: 'locked', manages: false, accessHelp: undefined })]),
      '/api/example-core-plugin/p1/job/stop': {},
    })
    show(TAB)
    expect(await screen.findByRole('status', { name: 'Access to Example Core plugin' })).toHaveTextContent('it starts nothing new')
    const button = await start()
    expect(button).toBeDisabled()
    expect(button.closest('[title]')).toHaveAttribute('title', 'Access to Example Core plugin has ended. Your administrator can restore it.')
    // The browser's own click, which a disabled fieldset stops; a dispatched event would pass it.
    act(() => button.click())
    expect(stop()).toBeEnabled()
    fireEvent.click(stop())
    await screen.findByText('Done.')
    expect(posts(sent)).toEqual([['/api/example-core-plugin/p1/job/stop', {}]])
  })

  test('a screen can say it in its own place', async () => {
    serve({ [STATE]: coreState([plugin({ locked: true })]) })
    show(SECTION)
    expect(await screen.findByText('Access to Example Core plugin has ended. Your administrator can restore it.')).toBeInTheDocument()
  })

  test('Root gets the buttons there too, a member the sentence alone', async () => {
    serve({ [STATE]: coreState([plugin()], [notice()]) })
    show(TAB)
    fireEvent.click(await screen.findByRole('button', { name: 'How to renew' }))
    expect(await screen.findByRole('dialog', { name: /How to renew/ })).toBeInTheDocument()
    cleanup()
    serve({ [STATE]: coreState([plugin()], [notice({ manages: false, accessHelp: undefined })]) })
    show(TAB)
    const banner = await screen.findByRole('status', { name: 'Access to Example Core plugin' })
    expect(banner).toHaveTextContent('Your administrator has been told.')
    expect(banner.querySelector('button')).toBeNull()
  })

  test('what the header already says on every page is not said twice, nor anything of another plugin', async () => {
    serve({ [STATE]: coreState([plugin()], [notice({ state: 'grace', everywhere: true }), notice({ pluginId: 'other', displayName: 'Other' })]) })
    show(TAB)
    await start()
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    expect(screen.queryByRole('status', { name: /^Access to/ })).toBeNull()
  })
})
