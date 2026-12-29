import type { AuditActor } from '@/lib/auditActor'
import { CORE_HOOKS_VERSION } from '@/lib/coreHooks/version'
import { pluginIdOfRepository } from '@/lib/plugins/access/accessKey'
import { recordAccessHelp } from '@/lib/plugins/access/accessCheck'
import type { StoredKey } from '@/lib/plugins/access/keyStore'
import { readWithStoredKey } from '@/lib/plugins/access/storedKeys'
import { distArchiveName, distMarkKey, keepNewest } from '@/lib/plugins/catalog'
import { now } from '@/lib/plugins/clock'
import { accessProblem } from '@/lib/plugins/distCatalog'
import { downloadReleaseFile, readDistCatalog } from '@/lib/plugins/distRepo'
import type { FetchDeps } from '@/lib/plugins/fetchRemote'
import prisma from '@/lib/prisma'
import { workRefusal, type WorkRefusal } from './activeWork'
import { coreRelease, verifyCoreCatalog, verifyCorePackage, type RunningVersions, type VerifiedCoreCatalog } from './coreCatalog'
import { coreSchema } from './dataDeletion'
import { beginOperation, cancelOperation, giveUpOperation, handOver, makeRoomForUpdate } from './operation'
import { stagePackage, writeRequest, type StagedPackage } from './operationFiles'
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
export type CoreInstallCode = WorkRefusal['code'] | 'not_its_own' | 'wrong_repository' | 'no_source' | 'access_mismatch' | 'other_source' | 'id_taken' | 'no_archive' | 'at_work'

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
  key: StoredKey | null
}

export interface StagedInstall {
  pluginId: string
  version: string
  operation: 'install' | 'update'
  operationId: string
}

export const running = (): RunningVersions => ({ redamon: process.env.NEXT_PUBLIC_REDAMON_VERSION || '0.0.0', coreHooks: CORE_HOOKS_VERSION })

/** The catalog that `repository` serves, checked, or the newer one of it that RedAmon has already seen. */
export async function acceptCoreCatalog(repository: string, read: { bytes: Buffer; sigBytes: Buffer }): Promise<Omit<DistPlugin, 'key'>> {
  const pluginId = pluginIdOfRepository(repository)
  const first = verifyCoreCatalog(read.bytes, read.sigBytes)
  // A signature covers bytes, not places: another plugin's true catalog must not be served here.
  if (first.catalog.source !== repository || first.catalog.pluginId !== pluginId) {
    throw new CoreInstallRefused('wrong_repository', `The catalog in ${repository} belongs to ${first.catalog.source}.`)
  }
  const newer = await keepNewest(distMarkKey(first.keyId, repository), { keyId: first.keyId, serial: first.catalog.serial, ...read })
  const verified = newer ? verifyCoreCatalog(newer.bytes, newer.sigBytes) : first
  await recordAccessHelp(repository, verified.catalog.plugins[0].accessHelp ?? null)
  return { ...verified, repository, pluginId, ...(newer ?? read) }
}

/** The plugin's signed catalog, read with a stored key that opens the repository and checked. */
export async function readDistPlugin(repository: string, deps: FetchDeps = {}): Promise<DistPlugin> {
  const { value: read, key } = await readWithStoredKey(repository, (credential) => readDistCatalog(repository, credential, deps))
  return { ...(await acceptCoreCatalog(repository, read)), key }
}

export async function checkAccess({ repository, catalog }: Pick<DistPlugin, 'repository' | 'catalog'>, deps: FetchDeps): Promise<void> {
  const problem = await accessProblem(repository, catalog.plugins[0].access, deps)
  if (problem) throw new CoreInstallRefused('access_mismatch', problem)
}

async function refuseWhileWorkRuns(): Promise<void> {
  const refusal = await workRefusal('Installing', 'installed')
  if (refusal) throw new CoreInstallRefused(refusal.code, refusal.message, refusal.work)
}

async function download({ repository, pluginId, key }: DistPlugin, version: string, size: number, deps: FetchDeps): Promise<Buffer> {
  const name = distArchiveName(pluginId, version)
  const archive = await downloadReleaseFile(repository, name, key && { accessKeyId: key.id }, { maxBytes: size }, deps)
  if (archive === null) throw new CoreInstallRefused('no_archive', `${repository} has no release file ${name}.`)
  return archive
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

interface Start {
  actor: AuditActor
  /** The RedAmon it is for: the one that runs, or the one an update brings. */
  runs: RunningVersions
  beside?: readonly string[]
}

/** Begins the operation. Whoever calls it hands a package over or undoes it. */
async function begin(plugin: DistPlugin, version: string, { actor, runs, beside }: Start): Promise<StagedInstall> {
  const release = coreRelease(plugin.catalog, version, runs)
  const operation = await operationFor(plugin)
  const { repository, pluginId, key } = plugin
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
    beside,
  })
  return { pluginId, version, operation, operationId }
}

/** The package, downloaded and checked. */
async function fetchPackage(plugin: DistPlugin, version: string, runs: RunningVersions, deps: FetchDeps): Promise<StagedPackage> {
  const { pluginId, catalog, bytes, sigBytes } = plugin
  const archive = await download(plugin, version, coreRelease(catalog, version, runs).size, deps)
  const { manifest } = verifyCorePackage(catalog, version, archive, runs)
  const problem = ownsProblem(pluginId, manifest, await coreSchema(), await ownsOfOthers(pluginId))
  if (problem) throw new CoreInstallRefused('not_its_own', `${problem}.`)
  return { catalog: bytes, signature: sigBytes, archive }
}

/** Runs `work`; when it fails, everything that `staged` holds by then is undone. */
async function orUndo(staged: readonly StagedInstall[], work: () => Promise<void>): Promise<void> {
  try {
    await work()
  } catch (e) {
    for (const { pluginId, operationId } of staged) {
      await cancelOperation(pluginId, operationId, 'the package could not be handed to the updater')
    }
    throw e
  }
}

const ask = ({ pluginId, version, operation, operationId }: StagedInstall, actor: AuditActor, forRelease: { redamon?: string } = {}) =>
  handOver({ pluginId, operationId, actor, ask: () => writeRequest(operationId, { op: operation, id: pluginId, version, ...forRelease }) })

export async function stageCoreInstall(
  { proof, repository, version }: { proof: RootProof; repository: string; version: string }, deps: FetchDeps = {},
): Promise<StagedInstall> {
  const actor = spendRootProof(proof)
  const plugin = await readDistPlugin(repository, deps)
  const runs = running()
  coreRelease(plugin.catalog, version, runs)
  await checkAccess(plugin, deps)
  await refuseWhileWorkRuns()
  const staged = await begin(plugin, version, { actor, runs })
  await orUndo([staged], async () => {
    // Asked again: what began before the operation is seen now, and nothing begins after it.
    await refuseWhileWorkRuns()
    await stagePackage(staged.operationId, await fetchPackage(plugin, version, runs, deps))
    await ask(staged, actor)
  })
  return staged
}

export interface WantedVersion {
  plugin: DistPlugin
  version: string
}

/**
 * Stages the versions that RedAmon's own update needs, for all of these plugins or for none. The update
 * stops the work that runs and carries them out itself, so running work is no reason to refuse. Each
 * request names the RedAmon it is for: should the update stop before that one is here, the updater
 * refuses it. The proof is spent now, because the catalogs that say what is wanted take a while to read.
 */
export function updateStager(proof: RootProof): (wanted: readonly WantedVersion[], runs: RunningVersions, deps?: FetchDeps) => Promise<void> {
  const actor = spendRootProof(proof)
  return async (wanted, runs, deps = {}) => {
    const packages: StagedPackage[] = []
    for (const { plugin, version } of wanted) {
      await checkAccess(plugin, deps)
      packages.push(await fetchPackage(plugin, version, runs, deps))
    }
    // Only now: what waits for one of these plugins is dropped for a package that is here.
    const beside = await makeRoomForUpdate(new Set(wanted.map((w) => w.plugin.pluginId)))
    const staged: StagedInstall[] = []
    await orUndo(staged, async () => {
      for (const [i, { plugin, version }] of wanted.entries()) {
        const one = await begin(plugin, version, { actor, runs, beside: [...beside, ...staged.map((s) => s.operationId)] })
        staged.push(one)
        await stagePackage(one.operationId, packages[i])
      }
      for (const one of staged) await ask(one, actor, { redamon: runs.redamon })
    })
  }
}

/** Ends an operation that is stuck or was never begun, so that work can start again. False while the updater is at work. */
export async function giveUpCoreOperation({ proof, pluginId }: { proof: RootProof; pluginId: string }): Promise<boolean> {
  return giveUpOperation(pluginId, spendRootProof(proof))
}
