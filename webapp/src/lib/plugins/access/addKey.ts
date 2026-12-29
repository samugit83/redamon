import type { AuditActor } from '@/lib/auditActor'
import prisma from '@/lib/prisma'
import { CatalogError, chooseRelease, type LoadedCatalog } from '../catalog'
import { acceptDistCatalog, accessProblem, forgetRecentCatalogs, type DistDeps } from '../distCatalog'
import { DistRepoError, readDistCatalog } from '../distRepo'
import { LifecycleError } from '../lifecycleCommon'
import { PLUGIN_PLATFORM_VERSION } from '../platformVersion'
import { pluginIdOfRepository } from './accessKey'
import { AccessKeyRefused, storeAccessKey } from './pasteKey'

/**
 * Adding a private Sandboxed plugin, or renewing the access to one: the pasted key is stored only
 * after the catalog of every repository it names was read with it and is a Sandboxed plugin's. A Core
 * plugin's key is Root's to store, because what it opens runs with full access to the server.
 *
 * The answer says what the key opens and nothing of the key.
 */
export interface AddedKey {
  endDate: string
  plugins: {
    id: string
    displayName: string
    source: string
    /** The newest version this RedAmon can run, or null. */
    version: string | null
    versions: string[]
    /** It is installed, and uses this key from now on. */
    installed: boolean
  }[]
}

const ROOT_ONLY = (id: string) => new LifecycleError(409, 'core_key_root_only',
  `This access key opens the Core plugin ${id}. A Core plugin runs with full access to the server, so only Root can add its key.`)

const STATUS_OF: Partial<Record<AccessKeyRefused['code'], number>> = { not_checked: 502, vault_unavailable: 503 }

function refusalOf(e: unknown): unknown {
  if (e instanceof AccessKeyRefused) return new LifecycleError(STATUS_OF[e.code] ?? 422, `access_key_${e.code}`, e.message)
  if (e instanceof CatalogError) return new LifecycleError(422, 'catalog_invalid', `This access key was not stored: ${e.message}`, [e.code])
  if (e instanceof DistRepoError) return new LifecycleError(502, 'catalog_unavailable', `This access key was not stored: ${e.message}`, [e.code])
  return e
}

async function sandboxedCatalog(repository: string, credential: { token: string }, deps: DistDeps): Promise<LoadedCatalog> {
  const id = pluginIdOfRepository(repository)
  // By the record too: a repository whose catalog can't tell may still be the source of an installed Core plugin.
  if (await prisma.corePluginInstall.count({ where: { OR: [{ source: repository }, { pluginId: id }] } })) throw ROOT_ONLY(id)
  let loaded: LoadedCatalog
  try {
    loaded = await acceptDistCatalog(repository, await readDistCatalog(repository, credential, deps), deps)
  } catch (e) {
    throw e instanceof CatalogError && e.code === 'core_catalog' ? ROOT_ONLY(id) : e
  }
  const problem = await accessProblem(repository, loaded.catalog.plugins[0].access, deps)
  if (problem) throw new LifecycleError(422, 'access_mismatch', problem)
  return loaded
}

export async function addSandboxedKey(
  { pluginId, accessKey, actor }: { pluginId?: string; accessKey: string; actor: AuditActor }, deps: DistDeps = {},
): Promise<AddedKey> {
  const catalogs: LoadedCatalog[] = []
  try {
    const stored = await storeAccessKey({ pluginId, accessKey, actor }, deps, async (repositories, credential) => {
      for (const repository of repositories) catalogs.push(await sandboxedCatalog(repository, credential, deps))
    })
    forgetRecentCatalogs(stored.repositories)
    return {
      endDate: stored.endDate.toISOString(),
      plugins: catalogs.map(({ catalog: { plugins: [plugin], revoked }, repository }) => ({
        id: plugin.id,
        displayName: plugin.displayName,
        source: repository!,
        version: chooseRelease(plugin, PLUGIN_PLATFORM_VERSION, revoked)?.version ?? null,
        versions: plugin.releases.map((r) => r.version),
        installed: stored.pluginIds.includes(plugin.id),
      })),
    }
  } catch (e) {
    throw refusalOf(e)
  }
}
