/**
 * What the installed Core plugins add to the screens, registered once when this module loads.
 * Browser and server both import it; the server's own half is serverRuntime.ts.
 *
 * One bad entry and none of the plugin's screens appear, with the reason in the log. Its screens
 * can't tell that its server.ts was refused, so they may show with no MCP tool or report section;
 * its features stay off (featureCheck.ts). The core and the other plugins never depend on it.
 */
import { WebappHooks, type PluginAgentTool, type PluginAttackSkill, type PluginLogGroup, type Slot, type SlotEntry } from '@/lib/coreHooks/webapp'
import { LOG_GROUPS } from '@/lib/logs/types'
import type { InstalledPlugin, WebappEntry } from './entries'
import { CORE_PLUGIN_ENTRIES, CORE_PLUGINS } from './index.generated'
import { pluginIdOf } from './qualifiedId'

export interface RefusedPlugin {
  id: string
  reason: string
}

export interface WebappRegistry {
  plugins: readonly InstalledPlugin[]
  slotEntries: readonly SlotEntry[]
  logGroups: readonly PluginLogGroup[]
  attackSkills: readonly PluginAttackSkill[]
  agentTools: readonly PluginAgentTool[]
  refused: readonly RefusedPlugin[]
}

/** Logged once: a refusal is the installer's or the plugin author's to fix, not the person's. */
export function refusal(id: string, error: unknown): RefusedPlugin {
  const reason = error instanceof Error ? error.message : String(error)
  console.error(`[core-plugins] ${id} is not loaded in the webapp: ${reason}`)
  return { id, reason }
}

function taken(kind: string, mine: readonly string[], theirs: readonly string[]): void {
  const both = mine.find((name) => theirs.includes(name))
  if (both) throw new Error(`the ${kind} ${both} already exists`)
}

export function registerCorePlugins(entries: readonly WebappEntry[], installed: readonly InstalledPlugin[]): WebappRegistry {
  const slotEntries: SlotEntry[] = []
  const logGroups: PluginLogGroup[] = []
  const attackSkills: PluginAttackSkill[] = []
  const agentTools: PluginAgentTool[] = []
  const refused: RefusedPlugin[] = []
  for (const { id, register } of entries) {
    try {
      if (!installed.some((p) => p.id === id)) throw new Error('the build record does not name it')
      const hooks = new WebappHooks(id)
      register(hooks)
      taken('log group', hooks.logGroups.map((g) => g.group), [...LOG_GROUPS, ...logGroups.map((g) => g.group)])
      taken('attack skill', hooks.attackSkills.map((s) => s.id), attackSkills.map((s) => s.id))
      // A tool of the core is refused by the agent, which then loads nothing of the plugin.
      taken('agent tool', hooks.agentTools.map((t) => t.name), agentTools.map((t) => t.name))
      slotEntries.push(...hooks.slotEntries)
      logGroups.push(...hooks.logGroups)
      attackSkills.push(...hooks.attackSkills)
      agentTools.push(...hooks.agentTools)
    } catch (error) {
      refused.push(refusal(id, error))
    }
  }
  const out = new Set(refused.map((r) => r.id))
  return { plugins: installed.filter((p) => !out.has(p.id)), slotEntries, logGroups, attackSkills, agentTools, refused }
}

export const CORE_PLUGIN_REGISTRY = registerCorePlugins(CORE_PLUGIN_ENTRIES, CORE_PLUGINS)

export function slotEntries(slot: Slot): SlotEntry[] {
  return CORE_PLUGIN_REGISTRY.slotEntries.filter((e) => e.slot === slot)
}

export function slotEntry(id: string | null | undefined): SlotEntry | null {
  return CORE_PLUGIN_REGISTRY.slotEntries.find((e) => e.id === id) ?? null
}

const JOB_KIND = /^core-plugin:([^:]+):([^:]+)$/

/** How a running plugin job reads in a list of scans, null for the core's own kinds. The
 *  orchestrator names it `core-plugin:<plugin id>:<kind>` (run_kind in core_plugin_jobs.py). */
export function pluginJobLabel(kind: string): string | null {
  const [, id, job] = JOB_KIND.exec(kind) ?? []
  if (!id) return null
  const name = CORE_PLUGIN_REGISTRY.plugins.find((p) => p.id === id)?.displayName ?? id
  return `${name}: ${job.replaceAll('_', ' ')}`
}

/** The page of the plugin's docs about the screen `id`, as `<plugin id>:<Page>`. */
export function slotDocsPage(id: string | null | undefined): string | null {
  const entry = slotEntry(id)
  return entry?.docsPage ? `${pluginIdOf(entry.id)}:${entry.docsPage}` : null
}
