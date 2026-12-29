/**
 * The webapp half of the Core plugin contract refuses what no reader could use, with the reason:
 * the plugin's author sees it at the first load, not a person in front of a broken screen.
 *
 * @vitest-environment node
 */
import { describe, expect, test, vi } from 'vitest'

vi.mock('@/lib/prisma', () => ({ default: {} }))

import { ServerHooks, type McpTool, type ReportSection } from './server'
import { WebappHooks, type PluginAgentTool, type PluginAttackSkill, type SlotEntry } from './webapp'

const load = async () => ({ default: () => null })
const slot: SlotEntry = { slot: 'graph.tabs', id: 'demo:map', label: 'Map', load, docsPage: 'Map' }
const skill: PluginAttackSkill = { id: 'demo_skill', name: 'Demo', description: 'A demo skill', shortLabel: 'DEMO' }
const tool: McpTool = {
  name: 'demo_status', title: 'Status', description: 'Says whether the demo plugin is installed, and nothing else at all.',
  scopes: ['recon:read'], level: 'R', effect: 'read', run: async () => ({}),
}
const section: ReportSection = { id: 'demo:report', title: 'Demo', render: async () => null }

const refuse = <T extends object>(add: (value: T) => void, good: T, cases: [Partial<Record<keyof T, unknown>>, RegExp][]) => {
  for (const [change, reason] of cases) expect(() => add({ ...good, ...change } as T), JSON.stringify(change)).toThrow(reason)
}

describe('WebappHooks', () => {
  test('keeps what was added, and hands out copies', () => {
    const hooks = new WebappHooks('demo')
    hooks.addSlotEntry(slot)
    hooks.addLogGroup({ group: 'demo_scan', label: 'Demo scan' })
    hooks.addAttackSkill(skill)
    expect(hooks.slotEntries).toEqual([slot])
    expect(hooks.logGroups).toEqual([{ group: 'demo_scan', label: 'Demo scan' }])
    expect(hooks.attackSkills).toEqual([skill])
    ;(hooks.slotEntries as SlotEntry[]).pop()
    expect(hooks.slotEntries).toHaveLength(1)
  })

  test('refuses a screen outside the slots, under another plugin’s name, twice, or without its parts', () => {
    const hooks = new WebappHooks('demo')
    refuse((e: SlotEntry) => hooks.addSlotEntry(e), slot, [
      [{ slot: 'graph.toolbar' }, /not a slot/],
      [{ id: 'map' }, /demo:<name>/],
      [{ id: 'other:map' }, /demo:<name>/],
      [{ id: 'demo:Map' }, /demo:<name>/],
      [{ id: 'demo:' }, /demo:<name>/],
      [{ label: ' ' }, /label/],
      [{ label: 'x'.repeat(41) }, /label/],
      [{ load: undefined }, /load/],
      [{ docsPage: '../Home' }, /page name/],
      [{ docsPage: 'demo:Map' }, /page name/],
      [{ slot: 'insights.sections' }, /no docsPage/],
    ])
    hooks.addSlotEntry(slot)
    expect(() => hooks.addSlotEntry(slot)).toThrow(/twice/)
  })

  test('refuses a log group or a skill whose name its other half could not have', () => {
    const hooks = new WebappHooks('demo')
    refuse((g: { group: string; label: string }) => hooks.addLogGroup(g), { group: 'demo_scan', label: 'Demo' }, [
      [{ group: 'Demo' }, /log group/], [{ group: '../x' }, /log group/], [{ label: '' }, /label/],
    ])
    refuse((s: PluginAttackSkill) => hooks.addAttackSkill(s), skill, [
      [{ id: 'user_skill:x' }, /skill id/], [{ name: '' }, /name/], [{ description: '' }, /description/],
      [{ shortLabel: 'NINECHARS' }, /shortLabel/],
    ])
    hooks.addAttackSkill(skill)
    expect(() => hooks.addAttackSkill(skill)).toThrow(/twice/)
  })
})

test('refuses the row of a tool the agent could not have', () => {
  const hooks = new WebappHooks('demo')
  const row: PluginAgentTool = { name: 'demo_scan', phases: ['exploitation'], dangerous: true }
  refuse((t: PluginAgentTool) => hooks.addAgentTool(t), row, [
    [{ name: 'Demo' }, /tool name/],
    [{ phases: [] }, /phases/],
    [{ phases: ['later'] }, /phases/],
    [{ dangerous: undefined }, /dangerous/],
  ])
  hooks.addAgentTool(row)
  expect(hooks.agentTools).toEqual([row])
  expect(() => hooks.addAgentTool(row)).toThrow(/twice/)
})

describe('ServerHooks', () => {
  test('refuses an MCP tool that says too little, or that would skip a check of the core', () => {
    const hooks = new ServerHooks('demo')
    refuse((t: McpTool) => hooks.addMcpTool(t), tool, [
      [{ name: 'Demo-Status' }, /tool name/],
      [{ title: '' }, /title/],
      [{ description: 'Status.' }, /description/],
      [{ scopes: [] }, /scopes/],
      [{ scopes: ['recon:everything'] }, /scopes/],
      [{ level: 'any' }, /project level/],
      [{ effect: 'none' }, /effect/],
      [{ effect: 'write' }, /level W/],
      [{ effect: 'destructive', level: 'R*', scopes: ['recon:scan'] }, /level W/],
      [{ effect: 'write', level: 'W' }, /scope that writes/],
      [{ input: { projectId: {} } }, /projectId/],
      [{ action: 'read' }, /that reads/],
      [{ effect: 'write', level: 'W', scopes: ['recon:scan'], action: 'Stop it' }, /name of an action/],
      [{ run: 'x' }, /run/],
    ])
    hooks.addMcpTool(tool)
    expect(() => hooks.addMcpTool(tool)).toThrow(/twice/)
    expect(hooks.mcpTools).toEqual([tool])
  })

  test('refuses a report section under another plugin’s name, without a title or a renderer, or twice', () => {
    const hooks = new ServerHooks('demo')
    refuse((s: ReportSection) => hooks.addReportSection(s), section, [
      [{ id: 'findings' }, /demo:<name>/], [{ title: '' }, /title/], [{ render: undefined }, /render/],
    ])
    hooks.addReportSection(section)
    expect(() => hooks.addReportSection(section)).toThrow(/twice/)
  })
})
