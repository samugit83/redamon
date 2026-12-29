/**
 * What the installed Core plugins add to the screens, registered once when this module loads.
 * Browser and server both import it; the server's own half is serverRuntime.ts.
 *
 * A plugin is taken whole or not at all: one bad entry and nothing of it appears, with the reason
 * in the log. The core and the other plugins never depend on it.
 */
import { WebappHooks, type PluginAttackSkill, type PluginLogGroup, type Slot, type SlotEntry } from '@/lib/coreHooks/webapp'
import { LOG_GROUPS } from '@/lib/logs/types'
import type { InstalledPlugin, WebappEntry } from './entries'
import { CORE_PLUGIN_ENTRIES, CORE_PLUGINS } from './index.generated'

export interface RefusedPlugin {
  id: string
  reason: string
}

export interface WebappRegistry {
  plugins: readonly InstalledPlugin[]
  slotEntries: readonly SlotEntry[]
  logGroups: readonly PluginLogGroup[]
  attackSkills: readonly PluginAttackSkill[]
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
  const refused: RefusedPlugin[] = []
  for (const { id, register } of entries) {
    try {
      if (!installed.some((p) => p.id === id)) throw new Error('the build record does not name it')
      const hooks = new WebappHooks(id)
      register(hooks)
      taken('log group', hooks.logGroups.map((g) => g.group), [...LOG_GROUPS, ...logGroups.map((g) => g.group)])
      taken('attack skill', hooks.attackSkills.map((s) => s.id), attackSkills.map((s) => s.id))
      slotEntries.push(...hooks.slotEntries)
      logGroups.push(...hooks.logGroups)
      attackSkills.push(...hooks.attackSkills)
    } catch (error) {
      refused.push(refusal(id, error))
    }
  }
  const out = new Set(refused.map((r) => r.id))
  return { plugins: installed.filter((p) => !out.has(p.id)), slotEntries, logGroups, attackSkills, refused }
}

export const CORE_PLUGIN_REGISTRY = registerCorePlugins(CORE_PLUGIN_ENTRIES, CORE_PLUGINS)

export function slotEntries(slot: Slot): SlotEntry[] {
  return CORE_PLUGIN_REGISTRY.slotEntries.filter((e) => e.slot === slot)
}

export function slotEntry(id: string | null | undefined): SlotEntry | null {
  return CORE_PLUGIN_REGISTRY.slotEntries.find((e) => e.id === id) ?? null
}

/** The page of the plugin's docs about the screen `id`, as `<plugin id>:<Page>`. */
export function slotDocsPage(id: string | null | undefined): string | null {
  const entry = slotEntry(id)
  return entry?.docsPage ? `${entry.id.split(':')[0]}:${entry.docsPage}` : null
}
