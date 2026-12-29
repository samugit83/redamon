/**
 * What a locked Core plugin may still do: everything but start new work.
 *
 * @vitest-environment node
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  findUnique: vi.fn(),
  record: { CORE_RECORD: null as unknown },
}))
vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
vi.mock('@/lib/prisma', () => ({ default: { corePluginInstall: { findUnique: h.findUnique } } }))
vi.mock('./server.generated', () => h.record)
vi.mock('./index.generated', () => ({ CORE_PLUGINS: [{ id: 'example', version: '1.0.0', displayName: 'Example Plugin' }] }))

import { NextRequest } from 'next/server'
import { GET } from '@/app/api/internal/core-hooks/access/route'
import { INSTALLING, coreOperationRefusal } from './__testing__/maintenance'
import { accessAllowsNewWork } from './accessCondition'
import { coreAccessResponse, requireCoreAccess } from './requireCoreAccess'
import { CORE_ALWAYS_AVAILABLE } from './safetyFloor'

const DAY = 86_400_000
const SOURCE = 'redamon-dist/redamon-dist-example'
const inDays = (days: number) => new Date(Date.now() + days * DAY)
const row = (change = {}) => ({
  pluginId: 'example', access: 'private', accessKeyId: 'k1', endDate: inDays(100), accessEndedAt: null, lastCheckResult: 'ok', latestSeenAt: null, ...change,
})
const STATES = {
  active: row(), ending: row({ endDate: inDays(10) }), grace: row({ endDate: inDays(-3) }), locked: row({ endDate: inDays(-15) }),
}
const LOCKED = { status: 403, code: 'core_access_locked', error: 'Access to Example Plugin has ended. Your administrator can restore it.' }

function installed(source: string | null, alwaysAvailable: string[] = []) {
  h.record.CORE_RECORD = { sha256: 'r', plugins: [{ id: 'example', archiveSha256: 'a', source, features: [], alwaysAvailable }] }
}

beforeEach(() => {
  h.findUnique.mockReset()
  installed(SOURCE)
})

describe('new work', () => {
  it.each(['active', 'ending', 'grace'] as const)('starts while access is %s', async (state) => {
    h.findUnique.mockResolvedValue(STATES[state])
    expect(await requireCoreAccess('example', 'start_scan')).toBeNull()
  })

  it('is refused while locked, naming the plugin and who can restore it', async () => {
    h.findUnique.mockResolvedValue(STATES.locked)
    expect(await requireCoreAccess('example', 'start_scan')).toEqual(LOCKED)
    const response = await coreAccessResponse('example', 'start_scan')
    expect(response?.status).toBe(403)
    expect(await response?.json()).toEqual({ error: LOCKED.error, code: LOCKED.code })
  })

  it('waits while any Core plugin is being installed; a locked plugin says that it is locked', async () => {
    coreOperationRefusal.mockResolvedValueOnce(INSTALLING).mockResolvedValueOnce(INSTALLING)
    h.findUnique.mockResolvedValue(STATES.active)
    expect(await requireCoreAccess('example', 'start_scan')).toEqual(INSTALLING)
    h.findUnique.mockResolvedValue(STATES.locked)
    expect(await requireCoreAccess('example', 'start_scan')).toEqual(LOCKED)
    coreOperationRefusal.mockReset()
  })

  it('starts in a public plugin and in one built here, which no key opens', async () => {
    h.findUnique.mockResolvedValue(row({ access: 'public', accessKeyId: null, endDate: null }))
    expect(await requireCoreAccess('example', 'start_scan')).toBeNull()
    installed(null)
    h.findUnique.mockReset()
    expect(await requireCoreAccess('example', 'start_scan')).toBeNull()
    expect(h.findUnique).not.toHaveBeenCalled()
  })

  it('is refused when the plugin has no record here', async () => {
    h.findUnique.mockResolvedValue(null)
    expect(await requireCoreAccess('example', 'start_scan')).toEqual(LOCKED)
  })

  it('reads the record at every call', async () => {
    h.findUnique.mockResolvedValueOnce(STATES.locked).mockResolvedValueOnce(STATES.active)
    expect([await accessAllowsNewWork({ id: 'example', source: SOURCE }), await accessAllowsNewWork({ id: 'example', source: SOURCE })])
      .toEqual([false, true])
  })

  it('is refused for a plugin that is not installed', async () => {
    expect(await requireCoreAccess('other', 'start_scan')).toMatchObject({ status: 404, code: 'core_plugin_not_installed' })
    h.record.CORE_RECORD = null
    expect((await coreAccessResponse('example', 'start_scan'))?.status).toBe(404)
  })
})

describe('what a lock never stops', () => {
  it.each(CORE_ALWAYS_AVAILABLE)('%s, though the manifest declares nothing, and without reading the record', async (action) => {
    h.findUnique.mockRejectedValue(new Error('database down'))
    expect(await requireCoreAccess('example', action)).toBeNull()
    expect(await requireCoreAccess('no-longer-installed', action)).toBeNull()
    expect(h.findUnique).not.toHaveBeenCalled()
  })

  it("an action the plugin's manifest adds", async () => {
    installed(SOURCE, ['clean_up'])
    h.findUnique.mockResolvedValue(STATES.locked)
    expect(await requireCoreAccess('example', 'clean_up')).toBeNull()
    expect(await requireCoreAccess('example', 'start_scan')).toEqual(LOCKED)
  })
})

describe('the question of the agent and the orchestrator', () => {
  const KEY = 'internal-key-of-the-test-000000000000'
  const ask = async (query: string, key = KEY) => {
    vi.stubEnv('INTERNAL_API_KEY', KEY)
    const answer = await GET(new NextRequest(`http://localhost/api/internal/core-hooks/access?${query}`, { headers: { 'x-internal-key': key } }))
    vi.unstubAllEnvs()
    return [answer.status, await answer.json()]
  }

  it('is answered as here, naming what was asked', async () => {
    h.findUnique.mockResolvedValue(STATES.active)
    expect(await ask('plugin=example&action=change')).toEqual([200, { plugin: 'example', action: 'change', allowed: true }])
    h.findUnique.mockResolvedValue(STATES.locked)
    expect(await ask('plugin=example&action=change')).toEqual([200, { plugin: 'example', action: 'change', allowed: false, error: LOCKED.error }])
    expect(await ask('plugin=example&action=read')).toEqual([200, { plugin: 'example', action: 'read', allowed: true }])
  })

  it('needs the internal key and two names', async () => {
    expect((await ask('plugin=example&action=change', 'scanner-key'))[0]).toBe(401)
    for (const query of ['', 'plugin=example', 'action=change', 'plugin=../x&action=change', 'plugin=example&action=Start']) {
      expect((await ask(query))[0]).toBe(400)
    }
    expect(h.findUnique).not.toHaveBeenCalled()
  })
})
