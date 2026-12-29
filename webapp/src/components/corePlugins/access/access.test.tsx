/**
 * What each person is told when the access to a private plugin ends: the header's banners, the dialog
 * that opens once, and the choices. What is said, when and to whom is notices.test.ts; this is what
 * the screens do with it.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'

const push = vi.hoisted(() => vi.fn())
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }), usePathname: () => '/graph' }))

import type { StateNotice } from '@/lib/corePlugins/coreState'
import { coreState, notice, plugin, posts, refusal, serve, show, STATE, type Answers } from '../__testing__/coreScreens'
import { AccessBanners } from './AccessBanners'
import { AccessHelpText } from './AccessHelp'

const ID = 'example-core-plugin'
const NOTICE = `/api/core-plugins/${ID}/notice`
const PLAN = `/api/core-plugins/${ID}/removal-plan`
const plan = { pluginId: ID, version: '1.0.0', removed: false, owns: { graphLabels: ['ExampleNote'] }, refusal: null }

const open = (pathname: string, notices: StateNotice[], more: Answers = {}) => {
  const sent = serve({ [STATE]: coreState([plugin()], notices), [NOTICE]: { ok: true }, [PLAN]: plan, ...more })
  show(<AccessBanners pathname={pathname} />)
  return sent
}
const banner = () => screen.findByRole('status', { name: 'Access to Example Core plugin' })
const buttons = (element: HTMLElement) => within(element).queryAllByRole('button').map((b) => b.textContent)

beforeEach(() => push.mockReset())
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

describe('the banners', () => {
  test('the ending is shown on the Plugins page, and not on every page', async () => {
    open('/plugins', [notice()])
    expect(buttons(await banner())).toEqual(['Paste a new access key', 'How to renew', 'Remind me in 7 days'])
    cleanup()
    open('/graph', [notice()])
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    expect(screen.queryByRole('status')).toBeNull()
  })

  test('the grace is on every page, can be put off for the day, and offers the removal', async () => {
    const sent = open('/graph', [notice({ state: 'grace', everywhere: true })])
    expect(buttons(await banner())).toEqual(['Paste a new access key', 'How to renew', 'Remove plugin…', 'Not today'])
    fireEvent.click(screen.getByRole('button', { name: 'Not today' }))
    await waitFor(() => expect(posts(sent)).toEqual([[NOTICE, { mark: 'dismiss_grace_today' }]]))
  })

  test('a Sandboxed plugin is removed on its card, so its banner does not offer it', async () => {
    open('/graph', [notice({ state: 'grace', everywhere: true, runtime: 'sandboxed' })])
    expect(buttons(await banner())).not.toContain('Remove plugin…')
  })

  test('someone who does not manage it never gets one here: the plugin’s own screens tell them', async () => {
    open('/plugins', [notice({ state: 'locked', manages: false, accessHelp: undefined })])
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    expect(screen.queryByRole('status')).toBeNull()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  test('nothing is shown when the state cannot be read', async () => {
    serve({ [STATE]: refusal(500, 'x', 'x') })
    show(<AccessBanners pathname="/plugins" />)
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    expect(screen.queryByRole('status')).toBeNull()
  })

  test('"access restored" goes once it is closed', async () => {
    const sent = open('/graph', [notice({ state: 'restored', everywhere: true })])
    fireEvent.click(within(await banner()).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(posts(sent)).toEqual([[NOTICE, { mark: 'restored_seen' }]]))
  })
})

describe('the locked dialog', () => {
  const locked = notice({ state: 'locked', dialogDue: true })

  test('opens by itself on any page, with what each choice does and the way to renew', async () => {
    open('/graph', [locked])
    const dialog = await screen.findByRole('dialog', { name: 'Example Core plugin is locked' })
    for (const choice of ['Renew', 'Stay locked', 'Remove plugin', 'Remove plugin and delete its data']) expect(within(dialog).getByText(choice, { selector: 'strong' })).toBeInTheDocument()
    expect(within(dialog).getByRole('link', { name: 'keys@example.com' })).toHaveAttribute('href', 'mailto:keys@example.com')
  })

  test('says what stands in the way of a removal', async () => {
    open('/graph', [locked], { [PLAN]: { ...plan, refusal: { code: 'work_running', message: 'A scan is running.' } } })
    expect(await screen.findByText(/can't be removed right now\. A scan is running\./)).toBeInTheDocument()
  })

  test('closing it is an answer: it is kept, changes nothing else, and it does not open again even when keeping it fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const sent = open('/graph', [locked], { [NOTICE]: refusal(500, 'x', 'x') })
    fireEvent.click(await screen.findByRole('button', { name: 'Close' , hidden: false }))
    await waitFor(() => expect(sent.filter((s) => s.path === STATE)).toHaveLength(2))
    expect(posts(sent)).toEqual([[NOTICE, { mark: 'close_locked_dialog' }]])
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  test('"Choose what to do…" opens it again at any time', async () => {
    open('/plugins', [notice({ state: 'locked' })])
    expect(screen.queryByRole('dialog')).toBeNull()
    fireEvent.click(await screen.findByRole('button', { name: 'Choose what to do…' }))
    expect(await screen.findByRole('dialog', { name: 'Example Core plugin is locked' })).toBeInTheDocument()
  })

  test('for a Sandboxed plugin, the way out is its own card', async () => {
    const sent = open('/graph', [{ ...locked, runtime: 'sandboxed' }])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('link', { name: 'Open Plugins' })).toHaveAttribute('href', '/plugins')
    expect(within(dialog).queryByRole('button', { name: /Remove/ })).toBeNull()
    expect(sent.some((s) => s.path === PLAN)).toBe(false)
  })
})

describe('renewing', () => {
  const renew = async (runtime: 'core' | 'sandboxed', more: Answers) => {
    const sent = open('/plugins', [notice({ runtime })], more)
    fireEvent.click(await screen.findByRole('button', { name: 'Paste a new access key' }))
    fireEvent.change(await screen.findByLabelText('Access key'), { target: { value: '  rdmk1.a.b  ' } })
    return sent
  }

  test('a Core plugin takes Root’s password, sent once with the key and gone from the page after', async () => {
    const path = `/api/core-plugins/${ID}/access-key`
    let answer: unknown = refusal(401, 'step_up_failed', 'That password is not right.')
    const sent = await renew('core', { [path]: () => answer })
    expect(screen.getByRole('button', { name: 'Check and store' })).toBeDisabled()
    const password = screen.getByLabelText('Your password')
    fireEvent.change(password, { target: { value: 'secret-pass' } })
    fireEvent.click(screen.getByRole('button', { name: 'Check and store' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('That password is not right.')
    expect(password).toHaveValue('')
    answer = { endDate: null, plugins: [] }
    fireEvent.change(password, { target: { value: 'secret-pass' } })
    fireEvent.click(screen.getByRole('button', { name: 'Check and store' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(posts(sent).at(-1)).toEqual([path, { accessKey: 'rdmk1.a.b', stepUpPassword: 'secret-pass' }])
  })

  test('a Sandboxed one is its manager’s, without a password', async () => {
    const sent = await renew('sandboxed', { '/api/plugins/access-keys': {} })
    expect(screen.queryByLabelText('Your password')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Check and store' }))
    await waitFor(() => expect(posts(sent)).toEqual([['/api/plugins/access-keys', { accessKey: 'rdmk1.a.b', pluginId: ID }]]))
  })
})

describe('the publisher’s sentence', () => {
  test.each([
    ['See https://example.com/renew.', 'https://example.com/renew'],
    ['Write to mailto:a@example.com, please', 'mailto:a@example.com'],
  ])('%s', (text, href) => {
    const { container } = show(<p><AccessHelpText text={text} /></p>)
    expect(screen.getByRole('link')).toHaveAttribute('href', href)
    expect(container.textContent).toBe(text.replace('mailto:', ''))
  })

  test('anything else stays text', () => {
    show(<p><AccessHelpText text={'<b>x</b> javascript:alert(1) http://example.com'} /></p>)
    expect(screen.queryByRole('link')).toBeNull()
    expect(screen.getByText('<b>x</b> javascript:alert(1) http://example.com')).toBeInTheDocument()
  })
})
