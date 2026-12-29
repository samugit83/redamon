/**
 * With no Core plugin, as RedAmon is published: the webapp has no entry of one anywhere, and asks
 * no service and no table about them.
 *
 * @vitest-environment node
 */
import { afterEach, expect, test, vi } from 'vitest'

const h = vi.hoisted(() => ({ prisma: vi.fn() }))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, table) => { h.prisma(table); throw new Error('read the database') } }) }))

import { coreFeatureAvailable } from '@/lib/coreHooks/features'
import { SLOTS } from '@/lib/coreHooks/webapp'
import { coreRunFields } from './runFields'
import { CORE_PLUGIN_REGISTRY, slotDocsPage, slotEntries } from './runtime'
import { CORE_RECORD } from './server.generated'
import { CORE_PLUGIN_SERVER_REGISTRY } from './serverRuntime'

const fetched = vi.fn()
vi.stubGlobal('fetch', fetched)
afterEach(() => {
  expect(h.prisma).not.toHaveBeenCalled()
  expect(fetched).not.toHaveBeenCalled()
})

test('nothing is registered, and no slot is filled', () => {
  expect(CORE_RECORD).toBeNull()
  for (const registry of [CORE_PLUGIN_REGISTRY, CORE_PLUGIN_SERVER_REGISTRY]) {
    expect(Object.entries(registry).filter(([, entries]) => entries.length > 0)).toEqual([])
  }
  expect(SLOTS.flatMap((slot) => slotEntries(slot))).toEqual([])
  expect(slotDocsPage('any:screen')).toBeNull()
})

test('no feature is available, and a run is told of no plugin', async () => {
  expect(await coreFeatureAvailable('network_mode')).toBe(false)
  expect(await coreRunFields(true)).toEqual({})
  expect(await coreRunFields(false)).toEqual({})
})
