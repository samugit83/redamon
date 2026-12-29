import { accessEndedReason } from '@/lib/corePlugins/copy'
import type { PluginAccess } from '@/lib/coreHooks/access'
import { useCoreState } from '../client'

/** Open until the answer is read, and when it can't be: the server decides either way. */
export function usePluginAccess(pluginId: string): PluginAccess {
  const plugin = useCoreState()?.plugins.find((p) => p.id === pluginId)
  if (!plugin?.locked) return { locked: false, reason: null, allows: () => true }
  return { locked: true, reason: accessEndedReason(plugin.displayName), allows: (action) => plugin.alwaysAvailable.includes(action) }
}
