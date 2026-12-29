/** @vitest-environment node */
import { afterEach, expect, it, vi } from 'vitest'
import type { CoreRecord } from './entries'

const h = vi.hoisted(() => ({ record: { CORE_RECORD: null as CoreRecord | null }, allows: vi.fn(), available: vi.fn() }))
vi.mock('./server.generated', () => h.record)
vi.mock('./accessCondition', () => ({ accessAllowsNewWork: h.allows }))
vi.mock('./featureCheck', () => ({ featureAvailable: h.available }))

import { coreRunFields } from './runFields'

type InstalledPlugin = CoreRecord['plugins'][number]
const plugin = (id: string, features: string[]) =>
  ({ id, archiveSha256: 'a', source: null, features, alwaysAvailable: [] }) as unknown as InstalledPlugin
afterEach(() => { h.record.CORE_RECORD = null; vi.restoreAllMocks() })

it('is nothing without a plugin, and asks nobody', async () => {
  expect(await coreRunFields(true)).toEqual({})
  expect(h.allows).not.toHaveBeenCalled()
  expect(h.available).not.toHaveBeenCalled()
})

it('names the plugins that may start work, and for a scan each feature', async () => {
  h.record.CORE_RECORD = { sha256: 'r', plugins: [plugin('one', ['f1', 'f2']), plugin('two', ['f2']), plugin('three', [])] }
  h.allows.mockImplementation(async ({ id }: { id: string }) => {
    if (id === 'three') throw new Error('database down')
    return id === 'one'
  })
  h.available.mockImplementation(async (feature: string) => feature === 'f1')
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  expect(await coreRunFields(false)).toEqual({ coreAccess: ['one'] })
  expect(h.available).not.toHaveBeenCalled()
  expect(await coreRunFields(true)).toEqual({ coreAccess: ['one'], coreFeatures: { f1: true, f2: false } })
})
