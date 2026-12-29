/**
 * Registering the installed Core plugins in the webapp: each is taken whole or refused whole, with
 * its reason in the log, and never at the cost of the core or of another plugin.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'

vi.mock('@/lib/prisma', () => ({ default: {} }))

import type { ServerHooks } from '@/lib/coreHooks/server'
import type { WebappHooks } from '@/lib/coreHooks/webapp'
import { CORE_PLUGIN_REGISTRY, pluginJobLabel, registerCorePlugins } from './runtime'
import { CORE_PLUGIN_SERVER_REGISTRY, registerServerPlugins } from './serverRuntime'

const load = async () => ({ default: () => null })
const installed = (...ids: string[]) => ids.map((id) => ({ id, version: '1.0.0', displayName: id }))
const plugin = (id: string, register: (hooks: WebappHooks) => void = (h) =>
  h.addSlotEntry({ slot: 'graph.tabs', id: `${id}:tab`, label: id, load })) => ({ id, register })
const mcpTool = (h: ServerHooks, name: string) => h.addMcpTool({
  name, title: name, description: 'A tool of a plugin made by this test, which answers nothing at all.',
  scopes: ['recon:read'], level: 'R', effect: 'read', run: async () => ({}),
})

let errors: ReturnType<typeof vi.spyOn>
beforeEach(() => { errors = vi.spyOn(console, 'error').mockImplementation(() => {}) })
afterEach(() => { errors.mockRestore() })

test('the public edition has no plugin', () => {
  expect(CORE_PLUGIN_REGISTRY).toEqual({ plugins: [], slotEntries: [], logGroups: [], attackSkills: [], agentTools: [], refused: [] })
  expect(CORE_PLUGIN_SERVER_REGISTRY).toEqual({ mcpTools: [], reportSections: [], refused: [] })
})

test('a plugin job reads as its plugin and kind, a kind of the core as nothing', () => {
  expect(pluginJobLabel('core-plugin:some-plugin:host_scan')).toBe('some-plugin: host scan')
  expect(['full_recon', 'core-plugin:x', ''].map(pluginJobLabel)).toEqual([null, null, null])
})

describe('a refused plugin adds nothing, and the others load', () => {
  test.each([
    ['is not in the build record', plugin('ghost'), /does not name it/],
    ['throws', plugin('bad', () => { throw new Error('boom') }), /boom/],
    ['uses another plugin’s name', plugin('bad', (h) => h.addSlotEntry({ slot: 'graph.tabs', id: 'good:tab', label: 'x', load })), /bad:<name>/],
    ['takes a log group of the core', plugin('bad', (h) => h.addLogGroup({ group: 'recon', label: 'Mine' })), /log group recon already exists/],
    ['fails after its first screen', plugin('bad', (h) => {
      h.addSlotEntry({ slot: 'graph.tabs', id: 'bad:tab', label: 'x', load })
      h.addLogGroup({ group: 'Not A Group', label: 'x' })
    }), /log group/],
  ])('one that %s', (_case, bad, reason) => {
    const registry = registerCorePlugins([bad, plugin('good')], installed('bad', 'good'))
    expect(registry.slotEntries.map((e) => e.id)).toEqual(['good:tab'])
    expect(registry.plugins.map((p) => p.id)).not.toContain(bad.id)
    expect(registry.refused).toEqual([{ id: bad.id, reason: expect.stringMatching(reason) }])
    expect(errors).toHaveBeenCalledWith(expect.stringContaining(bad.id))
  })

  test('the second of two plugins that share a log group or a skill', () => {
    const skill = { id: 'shared_skill', name: 'S', description: 'S', shortLabel: 'S' }
    const registry = registerCorePlugins([
      plugin('one', (h) => { h.addLogGroup({ group: 'shared', label: 'One' }); h.addAttackSkill(skill) }),
      plugin('two', (h) => h.addLogGroup({ group: 'shared', label: 'Two' })),
      plugin('three', (h) => h.addAttackSkill(skill)),
    ], installed('one', 'two', 'three'))
    expect(registry.logGroups).toEqual([{ group: 'shared', label: 'One' }])
    expect(registry.attackSkills).toEqual([skill])
    expect(registry.refused.map((r) => r.id)).toEqual(['two', 'three'])
  })
})

describe('the server half', () => {
  const webapp = registerCorePlugins([plugin('one'), plugin('two')], installed('one', 'two'))

  test('takes tools and sections, and refuses the second plugin of one tool name', () => {
    const registry = registerServerPlugins([
      { id: 'one', register: (h) => { mcpTool(h, 'shared_tool'); h.addReportSection({ id: 'one:r', title: 'R', render: async () => null }) } },
      { id: 'two', register: (h) => { mcpTool(h, 'two_tool'); mcpTool(h, 'shared_tool') } },
    ], webapp)
    expect(registry.mcpTools.map((t) => t.name)).toEqual(['shared_tool'])
    expect(registry.reportSections.map((s) => s.id)).toEqual(['one:r'])
    expect(registry.refused).toEqual([{ id: 'two', reason: expect.stringContaining('shared_tool') }])
  })

  test('is refused with its screens', () => {
    const half = registerCorePlugins([plugin('one', () => { throw new Error('boom') })], installed('one'))
    const registry = registerServerPlugins([{ id: 'one', register: (h) => mcpTool(h, 'one_tool') }], half)
    expect(registry.mcpTools).toEqual([])
  })
})
