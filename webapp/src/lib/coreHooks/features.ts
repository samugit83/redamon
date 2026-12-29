/** Whether a feature of a Core plugin may start new work. Server only. */
import { featureAvailable } from '@/lib/corePlugins/featureCheck'

/**
 * True only when an installed plugin declares `feature` in its core-plugin.json, every service runs
 * the same copy of that plugin, and its access allows new work. Never throws: what can't be read is
 * a no.
 *
 * Never ask it before a safety action (a stop, a delete, an export): those must work whatever the
 * plugin's state.
 */
export function coreFeatureAvailable(feature: string): Promise<boolean> {
  return featureAvailable(feature)
}
