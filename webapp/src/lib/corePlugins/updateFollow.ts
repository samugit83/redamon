import { versionCheck } from '@/app/api/version/check/versionCheck'
import type { DistDeps } from '@/lib/plugins/distCatalog'
import { isNewerVersion, satisfies } from '@/lib/semver'
import { CORE_PLUGINS } from './index.generated'
import { running } from './install'
import { CORE_RECORD } from './server.generated'
import { checkCoreUpdates, type PluginUpdateAnswer } from './updateCheck'

/**
 * The installed Core plugins that the newest RedAmon would leave behind, for the update notice and the
 * plugin's card. Only a notice: `./redamon.sh update` asks again, with the plugin interface that the new
 * RedAmon has. Which one that is, is not known here before it is downloaded, so this counts with the
 * one that runs.
 */
export type StaysBehind = { pluginId: string; displayName: string; installed: string; why: Exclude<PluginUpdateAnswer['answer'], 'covered'> }

export interface UpdateFollow {
  /** The newer RedAmon, or null when there is none. */
  target: string | null
  staysBehind: StaysBehind[]
}

export async function updateFollow(deps: DistDeps = {}): Promise<UpdateFollow> {
  const installed = CORE_RECORD?.plugins ?? []
  if (installed.length === 0) return { target: null, staysBehind: [] }
  const { latest_version: target } = await versionCheck()
  const runs = running()
  if (target === null || !isNewerVersion(runs.redamon, target)) return { target: null, staysBehind: [] }
  const left = installed.filter((p) => !satisfies(target, p.redamon))
  if (left.length === 0) return { target, staysBehind: [] }
  const answers = await checkCoreUpdates({ target: { ...runs, redamon: target }, plugins: left.map((p) => p.id) }, deps)
  const staysBehind = left.flatMap(({ id, version }): StaysBehind[] => {
    const answer = answers.find((a) => a.pluginId === id)?.answer ?? 'none'
    if (answer === 'covered') return []
    return [{ pluginId: id, displayName: CORE_PLUGINS.find((p) => p.id === id)?.displayName ?? id, installed: version, why: answer }]
  })
  return { target, staysBehind }
}
