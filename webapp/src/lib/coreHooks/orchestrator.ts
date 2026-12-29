/**
 * How a plugin's webapp part reaches the part of it that runs in the orchestrator. Server only: a
 * route of the plugin calls these after its own `requirePermission`, or an MCP tool from its `run`.
 */
import { callRoute, readJob, startJob, stopJob } from '@/lib/corePlugins/orchestratorPart'

/** A job of `addJobKind`: a project has at most one of each kind. */
export interface PluginJob {
  pluginId: string
  kind: string
  projectId: string
}

/**
 * Start a job under the checks that every scan of the core passes: the engagement, one person
 * writing a project at a time, the person's quota, no version being activated. `personId` is who
 * asks, `auth.effective.userId` in a route; whose data the job uses is the core's to say. `params`
 * reaches the job kind's `environment` as it is, so the plugin checks it.
 */
export function startPluginJob(job: PluginJob, personId: string, params?: Record<string, unknown>): Promise<Response> {
  return startJob(job, personId, params)
}

/** Works whatever the state of the plugin's access. */
export function stopPluginJob(job: PluginJob): Promise<Response> {
  return stopJob(job)
}

/** The job's `status`: idle, starting, running, completed, error or stopping. */
export function readPluginJob(job: PluginJob): Promise<Response> {
  return readJob(job)
}

/** Call a route of `addRoute`. `path` starts with `/`; `body` is sent as JSON. */
export function callPluginRoute(
  pluginId: string,
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<Response> {
  return callRoute(pluginId, method, path, body)
}
