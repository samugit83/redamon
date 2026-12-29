import { accessAllowsNewWork } from './accessCondition'
import { featureAvailable } from './featureCheck'
import { CORE_RECORD } from './server.generated'

/**
 * What a run is told of the Core plugins, among its project's settings: `coreAccess`, the plugins that
 * may start new work, for the agent and a scan; `coreFeatures` for a scan alone, whose container holds
 * no key to ask with (core_hooks/features.py), while the agent asks. Nothing when none is installed.
 *
 * Only their access: that no plugin is being installed was asked when the run was started. What can't
 * be read is a no.
 */
export async function coreRunFields(scan: boolean): Promise<{ coreAccess?: string[]; coreFeatures?: Record<string, boolean> }> {
  const plugins = CORE_RECORD?.plugins ?? []
  if (plugins.length === 0) return {}
  const may = await Promise.all(plugins.map((p) => accessAllowsNewWork(p).catch((error: unknown) => {
    console.warn(`[core-plugins] the access of ${p.id} could not be read:`, error)
    return false
  })))
  const coreAccess = plugins.filter((_, i) => may[i]).map((p) => p.id)
  if (!scan) return { coreAccess }
  const features = [...new Set(plugins.flatMap((p) => p.features))]
  const available = await Promise.all(features.map((f) => featureAvailable(f)))
  return { coreAccess, coreFeatures: Object.fromEntries(features.map((f, i) => [f, available[i]])) }
}
