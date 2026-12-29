import { storeAccessKey } from '@/lib/plugins/access/pasteKey'
import { chooseRelease } from '@/lib/plugins/catalog'
import { acceptDistCatalog, accessProblem, forgetRecentCatalogs, type DistDeps } from '@/lib/plugins/distCatalog'
import { readDistCatalog, type DistCredential } from '@/lib/plugins/distRepo'
import { PLUGIN_PLATFORM_VERSION } from '@/lib/plugins/platformVersion'
import prisma from '@/lib/prisma'
import { compareVersions, parseVersion } from '@/lib/semver'
import { CorePackageError, coreRelease, type RunningVersions } from './coreCatalog'
import { acceptCoreCatalog, checkAccess, readDistPlugin, running, type DistPlugin } from './install'
import { repositoryFor } from './repositoryFor'
import { spendRootProof, type RootProof } from './rootProof'

/**
 * Adding a plugin as Root: a pasted access key is stored once every catalog it opens was read and
 * checked, whichever type each plugin has; an open repository needs none. Nothing is installed: the
 * answer says what can be, and nothing of the key.
 */
export interface OfferedVersion {
  version: string
  /** Why this RedAmon can't install it, or null. */
  problem: string | null
}

export interface OfferedPlugin {
  id: string
  displayName: string
  description: string
  runtime: 'core' | 'sandboxed'
  access: 'public' | 'private'
  repository: string
  /** Newest first. */
  versions: OfferedVersion[]
  installedVersion: string | null
}

export interface AddedPlugins {
  /** When the stored key ends; null when none was needed. */
  endDate: string | null
  plugins: OfferedPlugin[]
}

const newestFirst = (a: OfferedVersion, b: OfferedVersion) => compareVersions(parseVersion(b.version), parseVersion(a.version))

function problemOf(check: () => unknown): string | null {
  try {
    check()
    return null
  } catch (e) {
    if (e instanceof CorePackageError) return e.message
    throw e
  }
}

/** The versions of a Core plugin's catalog, each with why it can't be installed here. */
export function offeredVersions({ catalog }: Pick<DistPlugin, 'catalog'>, runs: RunningVersions): OfferedVersion[] {
  return catalog.plugins[0].releases
    .map(({ version }) => ({ version, problem: problemOf(() => coreRelease(catalog, version, runs)) }))
    .sort(newestFirst)
}

async function offerCore(plugin: Pick<DistPlugin, 'catalog' | 'repository'>): Promise<OfferedPlugin> {
  const { id, displayName, description, access } = plugin.catalog.plugins[0]
  const row = await prisma.corePluginInstall.findUnique({ where: { pluginId: id } })
  return {
    id, displayName, description, access, runtime: 'core', repository: plugin.repository, versions: offeredVersions(plugin, running()),
    installedVersion: row?.removedAt === null ? row.version : null,
  }
}

/** What one repository of a pasted key holds. The key that signed its catalog says of which type it is. */
async function opened(repository: string, credential: DistCredential, deps: DistDeps): Promise<OfferedPlugin> {
  const read = await readDistCatalog(repository, credential, deps)
  try {
    const plugin = await acceptCoreCatalog(repository, read)
    await checkAccess(plugin, deps)
    return offerCore(plugin)
  } catch (e) {
    if (!(e instanceof CorePackageError && e.code === 'unknown_key')) throw e
  }
  const { catalog: { plugins: [plugin], revoked } } = await acceptDistCatalog(repository, read, deps)
  const problem = await accessProblem(repository, plugin.access, deps)
  if (problem) throw new CorePackageError('catalog_invalid', problem)
  const row = await prisma.pluginInstall.findUnique({ where: { pluginId: plugin.id } })
  const works = (version: string) =>
    chooseRelease({ id: plugin.id, releases: plugin.releases.filter((r) => r.version === version) }, PLUGIN_PLATFORM_VERSION, revoked)
  return {
    id: plugin.id, displayName: plugin.displayName, description: plugin.description, access: plugin.access, runtime: 'sandboxed', repository,
    versions: plugin.releases
      .map(({ version }) => ({ version, problem: works(version) ? null : 'It was revoked, or does not work with this RedAmon.' }))
      .sort(newestFirst),
    installedVersion: row && row.status !== 'available' ? row.activeVersion : null,
  }
}

/** `pluginId`: whose access is being renewed; a key that does not open it is refused. */
export async function addWithKey(
  { proof, accessKey, pluginId }: { proof: RootProof; accessKey: string; pluginId?: string }, deps: DistDeps = {},
): Promise<AddedPlugins> {
  const actor = spendRootProof(proof)
  const plugins: OfferedPlugin[] = []
  const stored = await storeAccessKey({ pluginId, accessKey, actor }, deps, async (repositories, credential) => {
    for (const repository of repositories) plugins.push(await opened(repository, credential, deps))
  })
  forgetRecentCatalogs(stored.repositories)
  return { endDate: stored.endDate.toISOString(), plugins }
}

export async function addFromRepository({ proof, repository }: { proof: RootProof; repository: string }, deps: DistDeps = {}): Promise<AddedPlugins> {
  spendRootProof(proof)
  const plugin = await readDistPlugin(repository, deps)
  await checkAccess(plugin, deps)
  return { endDate: plugin.key?.endDate.toISOString() ?? null, plugins: [await offerCore(plugin)] }
}

/** What the repository a plugin came from offers now, to update it or to install it again. */
export async function versionsOf(pluginId: string, deps: DistDeps = {}): Promise<OfferedPlugin> {
  return offerCore(await readDistPlugin(await repositoryFor(pluginId), deps))
}
