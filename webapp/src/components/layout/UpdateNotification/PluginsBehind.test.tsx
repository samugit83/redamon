/**
 * The update notice with Core plugins: for Root, a plugin the new RedAmon would leave behind, why, and
 * the two ways on. Everyone else, and a RedAmon without such a plugin, sees the command as before.
 */
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { coreState, plugin, serve, show, STATE } from '@/components/corePlugins/__testing__/coreScreens'

const h = vi.hoisted(() => ({ user: null as unknown }))
vi.mock('@/providers/AuthProvider', () => ({ useOptionalAuth: () => ({ user: h.user }), useAuth: () => ({ user: h.user }) }))
vi.mock('next/navigation', () => ({ usePathname: () => '/graph', useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }))

import { PluginsBehind } from './PluginsBehind'

const FOLLOW = '/api/core-plugins/update-follow'
const ROOT = { accountType: 'root', rbac: { root: { confirmed: true } } }
const behind = (pluginId: string, displayName: string, why: string) => ({ pluginId, displayName, installed: '1.0.0', why })
const view = () => show(<PluginsBehind command={(c) => <code>{c}</code>}><p>./redamon.sh update</p></PluginsBehind>)

beforeEach(() => { h.user = ROOT })
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

it.each([
  ['an admin', { accountType: 'admin', rbac: { root: { confirmed: true } } }, [plugin()]],
  ['a Root that nobody confirmed', { accountType: 'root', rbac: { root: { confirmed: false } } }, [plugin()]],
  ['Root without a Core plugin', ROOT, []],
])('%s sees the plain command, and nothing is asked', async (_who, user, plugins) => {
  h.user = user
  const sent = serve({ [STATE]: coreState(plugins), [FOLLOW]: { target: '9.0.0', staysBehind: [behind('example', 'Example', 'none')] } })
  view()
  await waitFor(() => expect(sent.length).toBeGreaterThan(0))
  expect(screen.getByText('./redamon.sh update')).toBeTruthy()
  expect(sent.map((s) => s.path)).toEqual([STATE])
})

it('every plugin follows: the plain command', async () => {
  const sent = serve({ [STATE]: coreState([plugin()]), [FOLLOW]: { target: '9.0.0', staysBehind: [] } })
  view()
  await waitFor(() => expect(sent.map((s) => s.path)).toContain(FOLLOW))
  await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
  expect(screen.getByText('./redamon.sh update')).toBeTruthy()
})

it('the check fails: the plain command, which asks again itself', async () => {
  serve({ [STATE]: coreState([plugin()]) })
  view()
  await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
  expect(screen.getByText('./redamon.sh update')).toBeTruthy()
})

it('no version yet: the reason, another try, and the update without it, which keeps its data', async () => {
  let asked = 0
  serve({ [STATE]: coreState([plugin()]), [FOLLOW]: () => (asked++ === 0
    ? { target: '9.0.0', staysBehind: [behind('example', 'Example', 'none')] } : { target: '9.0.0', staysBehind: [] }) })
  view()
  expect(await screen.findByText('No version of Example supports RedAmon 9.0.0 yet.')).toBeTruthy()
  expect(screen.queryByText('./redamon.sh update')).toBeNull()
  expect(screen.getByText('./redamon.sh update --without-core-plugin example')).toBeTruthy()
  expect(screen.getByText(/removes the plugin and keeps its data/)).toBeTruthy()
  fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByText('./redamon.sh update')).toBeTruthy()
})

it('access that ended: a new key can be pasted right there, and trying again would change nothing', async () => {
  serve({ [STATE]: coreState([plugin()]), [FOLLOW]: { target: '9.0.0', staysBehind: [behind('example', 'Example', 'access_ended')] } })
  view()
  fireEvent.click(await screen.findByRole('button', { name: 'Paste a new access key' }))
  expect(await screen.findByRole('dialog')).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()
})

it('two plugins: one command that leaves both', async () => {
  serve({ [STATE]: coreState([plugin()]), [FOLLOW]: { target: '9.0.0', staysBehind: [behind('one', 'One', 'none'), behind('two', 'Two', 'unreachable')] } })
  view()
  expect(await screen.findByText('./redamon.sh update --without-core-plugin one --without-core-plugin two')).toBeTruthy()
  expect(screen.getByText("Couldn't reach the releases of Two to find a version for RedAmon 9.0.0.")).toBeTruthy()
  expect(screen.getByText(/keeps their data/)).toBeTruthy()
})
