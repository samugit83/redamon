import type { AuditActor } from '@/lib/auditActor'
import { CORE_HOOKS_VERSION } from '@/lib/coreHooks/version'
import { pluginIdOfRepository } from '@/lib/plugins/access/accessKey'
import { otherKeysFor } from '@/lib/plugins/access/keyStore'
import { now } from '@/lib/plugins/clock'
import { DistRepoError, downloadAsset, listReleases, readDistCatalog, tokenNeeded, type DistCredential } from '@/lib/plugins/distRepo'
import type { FetchDeps } from '@/lib/plugins/fetchRemote'
import prisma from '@/lib/prisma'
import { workRefusal, type WorkRefusal } from './activeWork'
import { coreRelease, verifyCoreCatalog, verifyCorePackage, type RunningVersions, type VerifiedCoreCatalog } from './coreCatalog'
import { coreSchema } from './dataDeletion'
import { beginOperation, cancelOperation, giveUpOperation, handOver } from './operation'
import { stagePackage, writeRequest } from './operationFiles'
import { ownsProblem } from './owns'
import { ownsOfOthers } from './ownsOfOthers'
import { spendRootProof, type RootProof } from './rootProof'

/**
 * Installing or updating a Core plugin, the webapp's half: read and check the signed catalog, download
 * and check the package, and hand both to the updater, which trusts none of this and checks again.
 *
 * It takes Root's proof (rootProof.ts), so no route can start one by leaving out a check. From the
 * moment it begins no new work starts (maintenance.ts); a refusal on the way ends that at once and
 * leaves nothing staged.
 */
export type CoreInstallCode = WorkRefusal['code'] | 'not_its_own' | 'wrong_repository' | 'access_mismatch' | 'other_source' | 'id_taken' | 'no_archive'

export class CoreInstallRefused extends Error {
  constructor(
    readonly code: CoreInstallCode,
    message: string,
    /** For `work_running`: what runs, by project. */
    readonly details?: string[],
  ) {
    super(message)
    this.name = 'CoreInstallRefused'
  }
}

export interface DistPlugin extends VerifiedCoreCatalog {
  repository: string
  pluginId: string
  bytes: Buffer
  sigBytes: Buffer
  /** The stored key that opened the repository; null when it needs none. */
  key: { id: string; endDate: Date } | null
}

export interface StagedInstall {
  pluginId: string
  version: string
  operation: 'install' | 'update'
  operationId: string
}

const running = (): RunningVersions => ({ redamon: process.env.NEXT_PUBLIC_REDAMON_VERSION || '0.0.0', coreHooks: CORE_HOOKS_VERSION })

const credentialOf = (key: DistPlugin['key']): DistCredential => key && { accessKeyId: key.id }

/** The stored keys that name the repository, the plugin's own first, or none for a public one. */
async function keysFor(repository: string, pluginId: string): Promise<DistPlugin['key'][]> {
  const own = (await prisma.corePluginInstall.findUnique({ where: { pluginId } }))?.accessKeyId ?? null
  const keys = await otherKeysFor(repository, '')
  if (keys.length === 0) return [null]
  return keys.sort((a, b) => Number(b.id === own) - Number(a.id === own))
}

/** The plugin's signed catalog, read with a stored key that opens the repository and checked. */
export async function readDistPlugin(repository: string, deps: FetchDeps = {}): Promise<DistPlugin> {
  const pluginId = pluginIdOfRepository(repository)
  let refused: unknown
  for (const key of await keysFor(repository, pluginId)) {
    try {
      const { bytes, sigBytes } = await readDistCatalog(repository, credentialOf(key), deps)
      const verified = verifyCoreCatalog(bytes, sigBytes)
      // A signature covers bytes, not places: another plugin's true catalog must not be served here.
      if (verified.catalog.source !== repository || verified.catalog.pluginId !== pluginId) {
        throw new CoreInstallRefused('wrong_repository', `The catalog in ${repository} belongs to ${verified.catalog.source}.`)
      }
      return { ...verified, repository, pluginId, bytes, sigBytes, key }
    } catch (e) {
      if (!(e instanceof DistRepoError && e.code === 'access_ended')) throw e
      refused = e
    }
  }
  throw refused
}

/** The download decides whether a plugin is private; a catalog that says otherwise is wrong about it. */
async function checkAccess({ repository, catalog }: DistPlugin, deps: FetchDeps): Promise<void> {
  const closed = await tokenNeeded(repository, deps)
  if (closed === (catalog.plugins[0].access === 'private')) return
  throw new CoreInstallRefused('access_mismatch', closed
    ? `The catalog calls this plugin public, but ${repository} needs an access key.`
    : `The catalog calls this plugin private, but ${repository} is open to everyone.`)
}

async function refuseWhileWorkRuns(): Promise<void> {
  const refusal = await workRefusal('Installing', 'installed')
  if (refusal) throw new CoreInstallRefused(refusal.code, refusal.message, refusal.work)
}

async function download({ repository, pluginId, key }: DistPlugin, version: string, size: number, deps: FetchDeps): Promise<Buffer> {
  const name = `${pluginId}-${version}.tar.gz`
  const asset = (await listReleases(repository, credentialOf(key), deps)).flatMap((r) => r.assets).find((a) => a.name === name)
  if (!asset) throw new CoreInstallRefused('no_archive', `${repository} has no release file ${name}.`)
  return downloadAsset(repository, asset.id, credentialOf(key), { maxBytes: size }, deps)
}

/** Which operation this is, once nothing stands in its way. */
async function operationFor({ repository, pluginId }: DistPlugin): Promise<'install' | 'update'> {
  if (await prisma.pluginInstall.count({ where: { pluginId, status: { not: 'available' } } })) {
    throw new CoreInstallRefused('id_taken', `A Sandboxed plugin named ${pluginId} is installed. Uninstall it first.`)
  }
  const row = await prisma.corePluginInstall.findUnique({ where: { pluginId } })
  if (!row?.version || row.removedAt !== null) return 'install'
  if (row.source !== null && row.source !== repository) {
    throw new CoreInstallRefused('other_source', `${pluginId} was installed from ${row.source}, and is updated only from there.`)
  }
  return 'update'
}

export async function stageCoreInstall(
  { proof, repository, version }: { proof: RootProof; repository: string; version: string }, deps: FetchDeps = {},
): Promise<StagedInstall> {
  const actor: AuditActor = spendRootProof(proof)
  const plugin = await readDistPlugin(repository, deps)
  const release = coreRelease(plugin.catalog, version, running())
  await checkAccess(plugin, deps)
  const operation = await operationFor(plugin)
  await refuseWhileWorkRuns()

  const { pluginId, key } = plugin
  const { access, accessHelp } = plugin.catalog.plugins[0]
  const operationId = await beginOperation({
    pluginId,
    operation,
    args: { version, archiveSha256: release.sha256, keyId: plugin.keyId, actorId: actor.actorId },
    origin: {
      source: repository, access, accessHelp: accessHelp ?? null,
      ...(access === 'private' ? { accessKeyId: key?.id ?? null, endDate: key?.endDate ?? null } : { accessKeyId: null, endDate: null }),
      // GitHub accepted the key a moment ago.
      accessEndedAt: null, lockedAt: null, lastCheckAt: now(), lastCheckResult: 'ok',
    },
  })
  try {
    // Asked again: what began before the line above is seen here, and nothing begins after it.
    await refuseWhileWorkRuns()
    const archive = await download(plugin, version, release.size, deps)
    const { manifest } = verifyCorePackage(plugin.catalog, version, archive, running())
    const problem = ownsProblem(pluginId, manifest, await coreSchema(), await ownsOfOthers(pluginId))
    if (problem) throw new CoreInstallRefused('not_its_own', `${problem}.`)
    await stagePackage(operationId, { catalog: plugin.bytes, signature: plugin.sigBytes, archive })
    await handOver({ pluginId, operationId, actor, ask: () => writeRequest(operationId, { op: operation, id: pluginId, version }) })
  } catch (e) {
    await cancelOperation(pluginId, operationId, 'the package could not be handed to the updater')
    throw e
  }
  return { pluginId, version, operation, operationId }
}

/** Ends an operation that is stuck or was never begun, so that work can start again. False while the updater is at work. */
export async function giveUpCoreOperation({ proof, pluginId }: { proof: RootProof; pluginId: string }): Promise<boolean> {
  return giveUpOperation(pluginId, spendRootProof(proof))
}
