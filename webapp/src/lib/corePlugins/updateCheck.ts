import type { CorePluginInstall } from '@prisma/client'
import { accessState } from '@/lib/plugins/access/accessState'
import { now } from '@/lib/plugins/clock'
import { DistRepoError } from '@/lib/plugins/distRepo'
import type { FetchDeps } from '@/lib/plugins/fetchRemote'
import prisma from '@/lib/prisma'
import { compareVersions, parseVersion, satisfies } from '@/lib/semver'
import type { RunningVersions } from './coreCatalog'
import { readDistPlugin, updateStager, type DistPlugin } from './install'
import { CoreOperationBusy } from './operation'
import type { RootProof } from './rootProof'
import type { CoreCatalog } from './schemas/coreCatalog'

/**
 * Looks for the versions of installed Core plugins that work with another version of RedAmon.
 * `./redamon.sh update` asks for the plugins whose installed version does not, before it merges anything
 * (redamon.sh, _update_core_plugins_follow), and puts what is staged here in place after the merge.
 */
export type UpdateAnswer =
  /** This newer one does. */
  | { answer: 'covered'; version: string }
  /** Its access key no longer opens its repository. */
  | { answer: 'access_ended' }
  /** GitHub gave no answer. */
  | { answer: 'unreachable' }
  /** No newer version that does is out. */
  | { answer: 'none' }
  /** One that may is refused by RedAmon's own checks: the log says why. */
  | { answer: 'refused' }
  /** Another operation on a Core plugin is under way. */
  | { answer: 'busy' }

export type PluginUpdateAnswer = { pluginId: string } & UpdateAnswer

export interface UpdateCheck {
  target: RunningVersions
  plugins: readonly string[]
  /** Stages the versions found, when every one of the plugins has one. Only the update itself does. */
  stage?: RootProof
}

const works = (r: { redamon: string; coreHooks: string }, t: RunningVersions) => satisfies(t.redamon, r.redamon) && satisfies(t.coreHooks, r.coreHooks)

/** The newest version after `installed` that works with `target` and is not revoked. */
export function coveringVersion({ plugins: [{ releases }], revoked }: CoreCatalog, installed: string, target: RunningVersions): string | null {
  const versions = releases.filter((r) => works(r, target) && !revoked.some((x) => x.version === r.version)).map((r) => r.version)
  const newest = versions.reduce<string>((a, b) => (compareVersions(parseVersion(a), parseVersion(b)) >= 0 ? a : b), installed)
  return newest === installed ? null : newest
}

function problem(pluginId: string, e: unknown): UpdateAnswer {
  if (e instanceof CoreOperationBusy) return { answer: 'busy' }
  if (e instanceof DistRepoError) {
    if (e.code === 'access_ended' || e.code === 'needs_key') return { answer: 'access_ended' }
    if (e.code === 'no_release') return { answer: 'none' }
    if (e.code === 'unknown') return { answer: 'unreachable' }
  }
  console.error(`[core-plugins] a version of ${pluginId} for RedAmon's update was refused:`, e)
  return { answer: 'refused' }
}

type Found = { pluginId: string; answer: UpdateAnswer; plugin?: DistPlugin }

async function look(row: CorePluginInstall, target: RunningVersions, deps: FetchDeps): Promise<Found> {
  const { pluginId } = row
  // Built on this machine: there is no repository to look in.
  if (row.source === null) return { pluginId, answer: { answer: 'none' } }
  const { state } = accessState(row, now())
  if (state === 'grace' || state === 'locked') return { pluginId, answer: { answer: 'access_ended' } }
  try {
    const plugin = await readDistPlugin(row.source, deps)
    const version = coveringVersion(plugin.catalog, row.version!, target)
    return version === null ? { pluginId, answer: { answer: 'none' } } : { pluginId, plugin, answer: { answer: 'covered', version } }
  } catch (e) {
    return { pluginId, answer: problem(pluginId, e) }
  }
}

/** One answer for each of the plugins that is installed. */
export async function checkCoreUpdates({ target, plugins, stage: proof }: UpdateCheck, deps: FetchDeps = {}): Promise<PluginUpdateAnswer[]> {
  const stage = proof && updateStager(proof)
  const rows = await prisma.corePluginInstall.findMany({
    where: { pluginId: { in: [...plugins] }, version: { not: null }, removedAt: null }, orderBy: { pluginId: 'asc' },
  })
  const found = await Promise.all(rows.map((row) => look(row, target, deps)))
  const answers = found.map(({ pluginId, answer }) => ({ pluginId, ...answer }))
  const wanted = found.flatMap(({ plugin, answer }) => (plugin && answer.answer === 'covered' ? [{ plugin, version: answer.version }] : []))
  // One that cannot follow stops the update, and then nothing may be left staged for another.
  if (!stage || wanted.length < new Set(plugins).size) return answers
  try {
    await stage(wanted, target, deps)
    return answers
  } catch (e) {
    const failed = problem(plugins.join(', '), e)
    return answers.map(({ pluginId }) => ({ pluginId, ...failed }))
  }
}
