/**
 * What a Core plugin adds to the webapp's server: MCP tools and report sections. The plugin's
 * `webapp/server.ts`, optional, never reaches the browser:
 *
 *   export default function register(hooks: ServerHooks) {
 *     hooks.addMcpTool({ name: 'my_plugin_status', ... })
 *   }
 */
import type { z } from 'zod'
import { PROJECT_LEVELS, type ProjectLevel } from '@/lib/authz/permissions'
import { checkQualifiedId } from '@/lib/corePlugins/qualifiedId'
import { MCP_SCOPE_COPY } from '@/lib/mcp/scopeCopy'
import { isKnownScope, type McpScope } from '@/lib/mcpAuth'
import type { QualifiedId } from './webapp'

/** The project a call is about, already checked by the core. `userId` is its owner, whose data it is. */
export interface PluginProject {
  projectId: string
  userId: string
}

/** The project of an MCP call, and the person whose token made it. */
export interface McpCall extends PluginProject {
  actorId: string
}

/**
 * A tool of RedAmon's MCP server, always about one project. The core adds the `projectId` argument,
 * and before `run` checks the token's scopes, the person's access to the project at `level` and the
 * rate limit. Never read a project or a person from `args`.
 */
export interface McpTool {
  name: string
  title: string
  description: string
  scopes: readonly McpScope[]
  level: ProjectLevel
  /**
   * `destructive` when it overwrites or stops something: an MCP client then asks its person first.
   * Anything but `read` needs a scope that writes and a level of `W` or above.
   */
  effect: 'read' | 'write' | 'destructive'
  /**
   * What a call does. When the plugin's access has ended, only the core's safety actions and those of
   * the manifest's `alwaysAvailable` still run. `read` for a tool that reads, else `change`, new work.
   */
  action?: string
  /** The other arguments. */
  input?: z.ZodRawShape
  run: (args: Record<string, unknown>, call: McpCall) => Promise<unknown>
}

/** A section of a project's report, before the recommendations. */
export interface ReportSection {
  id: QualifiedId
  title: string
  /** The section's HTML, with every value from a target escaped, or null to leave the section out.
   *  After 30 seconds the report goes on without it, and says so. */
  render: (project: PluginProject) => Promise<string | null>
}

const TOOL = /^[a-z][a-z0-9_]{2,59}$/
const ACTION = /^[a-z][a-z0-9_]{1,39}$/
const EFFECTS: readonly McpTool['effect'][] = ['read', 'write', 'destructive']
// An agent chooses a tool by this text; a stub makes it unusable without saying why.
const MIN_DESCRIPTION = 60

/** Passed to the `register` of a plugin's `webapp/server.ts`. */
export class ServerHooks {
  readonly pluginId: string
  readonly #mcpTools: McpTool[] = []
  readonly #reportSections: ReportSection[] = []

  constructor(pluginId: string) {
    this.pluginId = pluginId
  }

  get mcpTools(): readonly McpTool[] {
    return [...this.#mcpTools]
  }

  get reportSections(): readonly ReportSection[] {
    return [...this.#reportSections]
  }

  addMcpTool(tool: McpTool): void {
    if (!TOOL.test(tool.name)) throw new Error(`${tool.name} is not a tool name`)
    if (this.#mcpTools.some((t) => t.name === tool.name)) throw new Error(`${tool.name} is added twice`)
    if (!tool.title.trim()) throw new Error(`${tool.name}: title is empty`)
    if (tool.description.trim().length < MIN_DESCRIPTION) {
      throw new Error(`${tool.name}: description needs at least ${MIN_DESCRIPTION} characters`)
    }
    if (tool.scopes.length === 0 || !tool.scopes.every(isKnownScope)) throw new Error(`${tool.name}: scopes must name MCP scopes`)
    if (!PROJECT_LEVELS.includes(tool.level)) throw new Error(`${tool.name}: ${tool.level} is not a project level`)
    if (!EFFECTS.includes(tool.effect)) throw new Error(`${tool.name}: effect must be one of ${EFFECTS.join(', ')}`)
    if (tool.effect !== 'read') {
      if (tool.level === 'R' || tool.level === 'R*') throw new Error(`${tool.name}: a tool that changes something needs level W or above`)
      if (tool.scopes.every((s) => MCP_SCOPE_COPY[s].access === 'read')) throw new Error(`${tool.name}: a tool that changes something needs a scope that writes`)
    }
    if (tool.action !== undefined) {
      if (!ACTION.test(tool.action)) throw new Error(`${tool.name}: ${tool.action} is not the name of an action`)
      if (tool.effect === 'read') throw new Error(`${tool.name}: the action of a tool that reads is read`)
    }
    if (tool.input && 'projectId' in tool.input) throw new Error(`${tool.name}: the core adds projectId`)
    if (typeof tool.run !== 'function') throw new Error(`${tool.name}: run must be a function`)
    this.#mcpTools.push({ ...tool })
  }

  addReportSection(section: ReportSection): void {
    checkQualifiedId(this.pluginId, section.id)
    if (this.#reportSections.some((s) => s.id === section.id)) throw new Error(`${section.id} is added twice`)
    if (!section.title.trim() || section.title.length > 80) throw new Error(`${section.id}: title must be 1 to 80 characters`)
    if (typeof section.render !== 'function') throw new Error(`${section.id}: render must be a function`)
    this.#reportSections.push({ ...section })
  }
}
