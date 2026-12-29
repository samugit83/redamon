/**
 * list_plugins: what a token's owner would see on the Plugins page, and nothing about a plugin's access,
 * its source or its state.
 *
 * @vitest-environment node
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  db: null as unknown as Record<string, unknown>,
  plugins: [] as object[],
  holds: vi.fn(async () => new Set(['plugins:use'])),
  allows: vi.fn<(id: string) => boolean>(),
}))
vi.mock('@/lib/prisma', () => ({ default: new Proxy({}, { get: (_t, k) => h.db[k as string] }) }))
vi.mock('@/lib/corePlugins/index.generated', () => ({ CORE_PLUGIN_ENTRIES: [], get CORE_PLUGINS() { return h.plugins } }))
vi.mock('@/lib/plugins/accessRules', () => ({ pluginAccessFor: async () => ({ allows: h.allows }) }))
vi.mock('./scopePermissions', () => ({ ownerCapabilities: h.holds }))

import { __resetRateLimiter, McpScopeError } from '@/lib/mcpAuth'
import { createFakePrisma } from '@/lib/plugins/__testing__/fakePrisma'
import { listPlugins } from './pluginTools'
import type { McpContext } from './tools'

const ctx = (scopes: string[] = ['recon:read']): McpContext => ({
  token: { tokenId: 't1', userId: 'owner', tokenPrefix: 'rdmn_mcp_aaaaaaaa', name: 'agent', scopes: scopes as never },
})

beforeEach(() => {
  __resetRateLimiter()
  h.holds.mockResolvedValue(new Set(['plugins:use']))
  h.allows.mockReturnValue(true)
  h.plugins = [{ id: 'example', displayName: 'Example', version: '1.2.0' }]
  const db = createFakePrisma()
  h.db = db as unknown as Record<string, unknown>
  db.seed('corePluginInstall', [{
    pluginId: 'example', version: '1.2.0', access: 'private', source: 'redamon-dist/redamon-dist-example', accessKeyId: 'key-1',
    accessHelp: 'Write to someone.', endDate: new Date('2027-01-01T00:00:00Z'), signer: 'dev:0123456789abcdef',
  }])
  db.seed('pluginInstall', [
    { pluginId: 'zeta', status: 'ready', activeVersion: '2.0.0', access: 'private', source: 'redamon-dist/redamon-dist-zeta', manifest: { displayName: 'Zeta' } },
    { pluginId: 'echo', status: 'failed', activeVersion: '1.1.0', manifest: { displayName: 'Echo' }, lastError: 'boom' },
    { pluginId: 'gone', status: 'available', activeVersion: null, manifest: { displayName: 'Gone' } },
  ])
})

describe('list_plugins', () => {
  it('names the installed plugins of both kinds, by id, name, version, runtime and access alone', async () => {
    expect(await listPlugins(ctx())).toEqual({ plugins: [
      { id: 'echo', displayName: 'Echo', version: '1.1.0', runtime: 'sandboxed', access: 'public' },
      { id: 'example', displayName: 'Example', version: '1.2.0', runtime: 'core', access: 'private' },
      { id: 'zeta', displayName: 'Zeta', version: '2.0.0', runtime: 'sandboxed', access: 'private' },
    ] })
  })

  it('leaves out a Sandboxed plugin the owner may not use, as the page does', async () => {
    h.allows.mockImplementation((id) => id !== 'zeta')
    expect((await listPlugins(ctx())).plugins.map((p) => p.id)).toEqual(['echo', 'example'])
  })

  it('is refused without the scope, and to an owner who may not open the Plugins page', async () => {
    await expect(listPlugins(ctx(['runs:write']))).rejects.toBeInstanceOf(McpScopeError)
    h.holds.mockResolvedValue(new Set(['recon:read']))
    await expect(listPlugins(ctx())).rejects.toMatchObject({ code: 'forbidden' })
  })
})
