import type { PluginInstall } from '@prisma/client'
import { distRepositoryRefusal, pluginIdOfRepository } from './access/accessKey'
import { accessState } from './access/accessState'
import { keysFor } from './access/keyStore'
import { loadCatalog, type LoadedCatalog } from './catalog'
import { now } from './clock'
import { accessProblem, fetchDistArchive, loadDistCatalog, type DistDeps, type LoadedDistCatalog } from './distCatalog'
import { DistRepoError, checkDistAccess } from './distRepo'
import { fetchRemote } from './fetchRemote'
import { LifecycleError } from './lifecycleCommon'

/**
 * Where a Sandboxed plugin comes from: the official catalog, or the distribution repository of a
 * private one. An install records it with what it means for the access to the plugin, and from then on
 * the plugin's catalog and archives come only from there.
 */
export const OFFICIAL_SOURCE = 'official'

/** What an install records about its source. */
export type Origin = Pick<
  PluginInstall,
  'source' | 'access' | 'accessKeyId' | 'endDate' | 'lastCheckAt' | 'lastCheckResult' | 'latestSeenAt' | 'accessEndedAt' | 'lockedAt' | 'accessHelp'
>

const openTo = (source: string): Origin => ({
  source, access: 'public', accessKeyId: null, endDate: null, lastCheckAt: null, lastCheckResult: null,
  latestSeenAt: null, accessEndedAt: null, lockedAt: null, accessHelp: null,
})

/** The source a request names for this plugin; undefined when it names none. */
export function namedSource(pluginId: string, source: unknown): string | undefined {
  if (source === undefined || source === OFFICIAL_SOURCE) return source as undefined | string
  if (distRepositoryRefusal(source) === null && pluginIdOfRepository(source as string) === pluginId) return source as string
  throw new LifecycleError(400, 'invalid_source', `source must be "${OFFICIAL_SOURCE}" or the distribution repository of ${pluginId}.`)
}

const RELEASE_URL_RE = /^https:\/\/github\.com\/([^/]+\/[^/]+)\/releases\/download\//

/** The plugin's distribution repository, when the release it was installed from is a file of it. */
export function repositoryOfRelease(pluginId: string, release: unknown): string | null {
  const url = (release as { url?: unknown } | null)?.url
  const repository = typeof url === 'string' ? RELEASE_URL_RE.exec(url)?.[1] : undefined
  return distRepositoryRefusal(repository) === null && pluginIdOfRepository(repository!) === pluginId ? repository! : null
}

export async function loadSourceCatalog(source: string, deps: DistDeps = {}): Promise<LoadedCatalog> {
  return source === OFFICIAL_SOURCE ? loadCatalog({ source: 'official' }) : loadDistCatalog(source, deps)
}

export async function fetchSourceArchive(url: string, source: string, deps: DistDeps = {}): Promise<Buffer> {
  return source === OFFICIAL_SOURCE ? (await fetchRemote(url, { kind: 'archive' })).bytes : fetchDistArchive(source, url, deps)
}

/** What installing from this catalog records. Refused when the download shows another access than the catalog says. */
export async function originOf(loaded: LoadedCatalog, deps: DistDeps = {}): Promise<Origin> {
  if (loaded.repository === undefined) return openTo(OFFICIAL_SOURCE)
  const { repository, key, catalog } = loaded as LoadedDistCatalog
  const { access, accessHelp } = catalog.plugins[0]
  const problem = await accessProblem(repository, access, deps)
  if (problem) throw new LifecycleError(409, 'access_mismatch', problem)
  if (access === 'public') return openTo(repository)
  if (!key) throw new DistRepoError('needs_key', repository)
  const answer = await checkDistAccess(repository, { accessKeyId: key.id }, deps)
  if (answer.result === 'ended') throw new DistRepoError('access_ended', repository)
  if (answer.result === 'unknown') throw new DistRepoError('unknown', repository, answer.reason)
  return {
    ...openTo(repository), access: 'private', accessKeyId: key.id, endDate: answer.endDate ?? key.endDate,
    lastCheckAt: now(), lastCheckResult: 'ok', latestSeenAt: answer.date, accessHelp: accessHelp ?? null,
  }
}

/**
 * The same for an uploaded catalog, which proves nothing about access: files can be copied, so a
 * repository's plugin needs a stored key that names the repository and has not ended. What is already
 * known about a key is kept, or installing again would undo a lock.
 */
export async function uploadedOrigin(loaded: LoadedCatalog, before: PluginInstall | null): Promise<Origin> {
  const { repository } = loaded
  if (repository === undefined) return openTo(OFFICIAL_SOURCE)
  const accessHelp = loaded.catalog.plugins[0].accessHelp ?? null
  const own = before?.source === repository && before.access === 'private' && before.accessKeyId !== null ? before : null
  const others = (await keysFor(repository)).filter((k) => k.id !== own?.accessKeyId).sort((a, b) => b.endDate.getTime() - a.endDate.getTime())
  const candidates: Origin[] = [
    ...(own ? [originIn(own)] : []),
    ...others.map((k) => ({ ...openTo(repository), access: 'private', accessKeyId: k.id, endDate: k.endDate, accessEndedAt: k.refusedAt })),
  ]
  const usable = candidates.find((o) => accessState(o, now()).state !== 'locked')
  if (!usable) {
    throw new LifecycleError(422, 'access_key_required', candidates.length
      ? `The access key stored for ${repository} has ended. Paste a new one, then install the file.`
      : `This plugin is private. Paste an access key for ${repository} first, then install the file.`)
  }
  return { ...usable, lockedAt: null, accessHelp }
}

function originIn({ source, access, accessKeyId, endDate, lastCheckAt, lastCheckResult, latestSeenAt, accessEndedAt, lockedAt, accessHelp }: PluginInstall): Origin {
  return { source, access, accessKeyId, endDate, lastCheckAt, lastCheckResult, latestSeenAt, accessEndedAt, lockedAt, accessHelp }
}
