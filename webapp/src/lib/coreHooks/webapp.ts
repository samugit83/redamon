/**
 * What a Core plugin adds to RedAmon's screens. The plugin's `webapp/index.ts`:
 *
 *   export default function register(hooks: WebappHooks) {
 *     hooks.addSlotEntry({ slot: 'graph.tabs', id: 'my-plugin:map', label: 'My map', load: () => import('./MyMap') })
 *   }
 *
 * This file and everything it imports reach the browser. What runs on the server goes in
 * `webapp/server.ts` (coreHooks/server.ts). Everything here only adds: a core screen, tab or name
 * is never replaced or removed.
 */
import type { ComponentType } from 'react'
import { checkQualifiedId } from '@/lib/corePlugins/qualifiedId'

/** The places a plugin can add a screen to. */
export const SLOTS = [
  /** A tab of the graph page, after the core's own. */
  'graph.tabs',
  /** An entry of the graph page's table menu, beside the core's Red Zone tables. */
  'redZone.sections',
  /** A card under the overview of Insights. */
  'insights.sections',
  /** A tab of a saved project's settings. The plugin stores what the person sets there itself. */
  'project.settings.sections',
] as const
export type Slot = (typeof SLOTS)[number]

/** `<plugin id>:<name>`, so two plugins never use one name. */
export type QualifiedId = `${string}:${string}`

/** What every screen of a plugin gets. Who may read or change the project is decided by the routes it calls. */
export interface SlotProps {
  projectId: string
}

export interface SlotEntry {
  slot: Slot
  id: QualifiedId
  label: string
  /** Fetched when the screen is first opened, so a plugin adds nothing to a page's first load. */
  load: () => Promise<{ default: ComponentType<SlotProps> }>
  /** The page of the plugin's own docs about this screen: AI Navigator reads it first when asked
   *  from here. Not for a card of Insights. */
  docsPage?: string
}

/** The name of a log group that the plugin's orchestrator part registers under the same `group`. */
export interface PluginLogGroup {
  group: string
  label: string
}

/** The row, off by default, of an attack skill that the plugin's agent part registers under the same `id`. */
export interface PluginAttackSkill {
  id: string
  name: string
  description: string
  /** The badge in the chat, at most eight characters. */
  shortLabel: string
}

/**
 * The row of a tool that the plugin's agent part adds under the same `name`: a person sets its
 * phases there and can forbid it. `phases` and `dangerous` repeat what the agent part says.
 */
export interface PluginAgentTool {
  name: string
  phases: readonly AgentPhase[]
  dangerous: boolean
}

export const AGENT_PHASES = ['informational', 'exploitation', 'post_exploitation'] as const
export type AgentPhase = (typeof AGENT_PHASES)[number]

const LABEL_MAX = 40
const PAGE = /^[A-Za-z0-9][A-Za-z0-9-]{0,120}$/
const GROUP = /^[a-z][a-z0-9_]{1,39}$/
const SKILL = /^[a-z][a-z0-9_]{2,63}$/
const TOOL = SKILL

function text(what: string, value: string, max: number): void {
  if (typeof value !== 'string' || !value.trim() || value.length > max) {
    throw new Error(`${what} must be 1 to ${max} characters`)
  }
}

/** Passed to the `register` of a plugin's `webapp/index.ts`. */
export class WebappHooks {
  readonly pluginId: string
  readonly #slotEntries: SlotEntry[] = []
  readonly #logGroups: PluginLogGroup[] = []
  readonly #attackSkills: PluginAttackSkill[] = []
  readonly #agentTools: PluginAgentTool[] = []

  constructor(pluginId: string) {
    this.pluginId = pluginId
  }

  get slotEntries(): readonly SlotEntry[] {
    return [...this.#slotEntries]
  }

  get logGroups(): readonly PluginLogGroup[] {
    return [...this.#logGroups]
  }

  get attackSkills(): readonly PluginAttackSkill[] {
    return [...this.#attackSkills]
  }

  get agentTools(): readonly PluginAgentTool[] {
    return [...this.#agentTools]
  }

  addSlotEntry(entry: SlotEntry): void {
    if (!SLOTS.includes(entry.slot)) throw new Error(`${entry.slot} is not a slot`)
    checkQualifiedId(this.pluginId, entry.id)
    if (this.#slotEntries.some((e) => e.id === entry.id)) throw new Error(`${entry.id} is added twice`)
    text(`${entry.id}: label`, entry.label, LABEL_MAX)
    if (typeof entry.load !== 'function') throw new Error(`${entry.id}: load must be a function`)
    if (entry.docsPage !== undefined && !PAGE.test(entry.docsPage)) throw new Error(`${entry.id}: ${entry.docsPage} is not a page name`)
    // Insights shows every card at once, so no one of them is the open screen.
    if (entry.docsPage !== undefined && entry.slot === 'insights.sections') throw new Error(`${entry.id}: a card of Insights has no docsPage`)
    this.#slotEntries.push({ ...entry })
  }

  addLogGroup(group: PluginLogGroup): void {
    if (!GROUP.test(group.group)) throw new Error(`${group.group} is not a log group`)
    if (this.#logGroups.some((g) => g.group === group.group)) throw new Error(`${group.group} is added twice`)
    text(`${group.group}: label`, group.label, LABEL_MAX)
    this.#logGroups.push({ ...group })
  }

  addAttackSkill(skill: PluginAttackSkill): void {
    if (!SKILL.test(skill.id)) throw new Error(`${skill.id} is not a skill id`)
    if (this.#attackSkills.some((s) => s.id === skill.id)) throw new Error(`${skill.id} is added twice`)
    text(`${skill.id}: name`, skill.name, LABEL_MAX)
    text(`${skill.id}: description`, skill.description, 200)
    text(`${skill.id}: shortLabel`, skill.shortLabel, 8)
    this.#attackSkills.push({ ...skill })
  }

  addAgentTool(tool: PluginAgentTool): void {
    if (!TOOL.test(tool.name)) throw new Error(`${tool.name} is not a tool name`)
    if (this.#agentTools.some((t) => t.name === tool.name)) throw new Error(`${tool.name} is added twice`)
    if (tool.phases.length === 0 || !tool.phases.every((p) => AGENT_PHASES.includes(p))) {
      throw new Error(`${tool.name}: phases must be some of ${AGENT_PHASES.join(', ')}`)
    }
    if (typeof tool.dangerous !== 'boolean') throw new Error(`${tool.name}: dangerous must be true or false`)
    this.#agentTools.push({ ...tool, phases: [...tool.phases] })
  }
}
