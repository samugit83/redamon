/**
 * Which installed Core plugins the newest RedAmon would leave behind, and why, as the update notice says it.
 *
 * @vitest-environment node
 */
import { beforeEach, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ version: vi.fn(), check: vi.fn(), built: [] as unknown[] }))
vi.mock('@/app/api/version/check/versionCheck', () => ({ versionCheck: h.version }))
vi.mock('./updateCheck', () => ({ checkCoreUpdates: h.check }))
vi.mock('./install', () => ({ running: () => ({ redamon: '8.2.0', coreHooks: '1.0.0' }) }))
vi.mock('./index.generated', () => ({ CORE_PLUGINS: [{ id: 'one', displayName: 'One', version: '1.0.0' }], CORE_PLUGIN_ENTRIES: [] }))
vi.mock('./server.generated', () => ({ get CORE_RECORD() { return h.built.length ? { plugins: h.built } : null } }))

import { staysBehindText, updateWithout } from '@/components/corePlugins/updateText'
import { updateFollow } from './updateFollow'

const plugin = (id: string, redamon: string) => ({ id, version: '1.0.0', redamon })

beforeEach(() => {
  h.version.mockReset().mockResolvedValue({ latest_version: '9.0.0' })
  h.check.mockReset().mockResolvedValue([])
  h.built = [plugin('one', '>=8.0.0 <9.0.0'), plugin('two', '>=8.0.0 <10.0.0')]
})

it('asks nothing when no plugin is installed, there is no newer RedAmon, or every plugin works with it', async () => {
  h.built = []
  expect(await updateFollow()).toEqual({ target: null, staysBehind: [] })
  expect(h.version).not.toHaveBeenCalled()
  h.built = [plugin('two', '>=8.0.0 <10.0.0')]
  expect(await updateFollow()).toEqual({ target: '9.0.0', staysBehind: [] })
  h.built = [plugin('one', '>=8.0.0 <9.0.0')]
  for (const latest_version of ['8.2.0', '8.1.0', null]) {
    h.version.mockResolvedValue({ latest_version })
    expect(await updateFollow()).toEqual({ target: null, staysBehind: [] })
  }
  expect(h.check).not.toHaveBeenCalled()
})

it('asks only for the ones left behind, for the version RedAmon itself found', async () => {
  h.check.mockResolvedValue([{ pluginId: 'one', answer: 'access_ended' }])
  expect(await updateFollow()).toEqual({ target: '9.0.0', staysBehind: [{ pluginId: 'one', displayName: 'One', installed: '1.0.0', why: 'access_ended' }] })
  expect(h.check).toHaveBeenCalledWith({ target: { redamon: '9.0.0', coreHooks: '1.0.0' }, plugins: ['one'] }, {})
})

it('a plugin with a version that works is not left behind, and one without an answer is', async () => {
  h.check.mockResolvedValue([{ pluginId: 'one', answer: 'covered' }])
  expect((await updateFollow()).staysBehind).toEqual([])
  h.check.mockResolvedValue([])
  expect((await updateFollow()).staysBehind).toMatchObject([{ why: 'none' }])
})

it('each reason has its sentence, and the command names every plugin that stays', () => {
  const says = (why: 'access_ended' | 'unreachable' | 'none' | 'refused' | 'busy') => staysBehindText({ pluginId: 'one', displayName: 'One', installed: '1.0.0', why }, '9.0.0')
  expect(says('access_ended')).toBe("One 1.0.0 doesn't support RedAmon 9.0.0, and the version that does needs access that has ended.")
  expect(says('unreachable')).toMatch(/^Couldn't reach the releases of One/)
  expect(says('none')).toBe('No version of One supports RedAmon 9.0.0 yet.')
  expect(new Set((['access_ended', 'unreachable', 'none', 'refused', 'busy'] as const).map(says)).size).toBe(5)
  expect(updateWithout(['one', 'two'])).toBe('./redamon.sh update --without-core-plugin one --without-core-plugin two')
})
