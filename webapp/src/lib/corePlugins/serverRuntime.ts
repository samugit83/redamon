/** The server's half of runtime.ts: the MCP tools and report sections of the installed Core plugins. */
import { ServerHooks, type McpTool, type ReportSection } from '@/lib/coreHooks/server'
import type { ServerEntry } from './entries'
import { CORE_PLUGIN_REGISTRY, refusal, type RefusedPlugin, type WebappRegistry } from './runtime'
import { CORE_PLUGIN_SERVER_ENTRIES } from './server.generated'

/** `pluginId` is the core's word for whose tool it is, for the question about its access. */
export type RegisteredMcpTool = McpTool & { readonly pluginId: string }

export interface ServerRegistry {
  mcpTools: readonly RegisteredMcpTool[]
  reportSections: readonly ReportSection[]
  refused: readonly RefusedPlugin[]
}

export function registerServerPlugins(entries: readonly ServerEntry[], webapp: WebappRegistry): ServerRegistry {
  const mcpTools: RegisteredMcpTool[] = []
  const reportSections: ReportSection[] = []
  const refused: RefusedPlugin[] = []
  for (const { id, register } of entries) {
    try {
      if (!webapp.plugins.some((p) => p.id === id)) throw new Error('its screens are not loaded')
      const hooks = new ServerHooks(id)
      register(hooks)
      const both = hooks.mcpTools.find((t) => mcpTools.some((other) => other.name === t.name))
      if (both) throw new Error(`the MCP tool ${both.name} already exists`)
      mcpTools.push(...hooks.mcpTools.map((tool) => ({ ...tool, pluginId: id })))
      reportSections.push(...hooks.reportSections)
    } catch (error) {
      refused.push(refusal(id, error))
    }
  }
  return { mcpTools, reportSections, refused }
}

export const CORE_PLUGIN_SERVER_REGISTRY = registerServerPlugins(CORE_PLUGIN_SERVER_ENTRIES, CORE_PLUGIN_REGISTRY)
