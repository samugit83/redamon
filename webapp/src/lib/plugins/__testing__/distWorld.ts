/**
 * A Sandboxed plugin with a distribution repository of its own: the `echo` archive and its catalog on
 * the fake GitHub of accessWorld.ts, signed with a key made for the test that stands in the keyrings
 * while the world is open.
 *
 * Production code takes its fetch transport as a dep; a test of a route or of a default mocks
 * `fetchRemote` with `github.deps` instead (vi.mock has to sit in the test file).
 */
import { CORE_KEYS } from '@/lib/corePlugins/coreKeyring'
import { forgetRecentCatalogs, type DistDeps } from '../distCatalog'
import { PRIVATE_CATALOG_KEYS, type TrustedKey } from '../keyring'
import type { LifecycleDeps } from '../lifecycle'
import { fetchSourceArchive, loadSourceCatalog, originOf } from '../pluginSource'
import { OTHER, PLUGIN, repositoryOf, startAccessWorld, type AccessWorld } from './accessWorld'
import { buildCatalog, type BuildCatalogInput, type BuiltCatalog } from './catalogBuilder'
import { echoArchive, type EchoArchive, type EchoArchiveOptions } from './echoArchive'
import { makeKeyPair, type TestKeyPair } from './ed25519'

export const ECHO = 'echo'
export const ECHO_REPOSITORY = repositoryOf(ECHO)
/** As GitHub writes a token's end; months after every clock these tests pin. */
export const END = '2027-06-30 18:00:00 UTC'

export interface PublishEcho extends Partial<Omit<BuildCatalogInput, 'releases'>> {
  versions?: EchoArchiveOptions[]
  access?: string
  /** Whether the repository needs a token, when it is not what the catalog says. */
  closed?: boolean
  accessHelp?: string
  runtime?: string
  /** The repository the files are put in, when it is not the plugin's own. */
  repository?: string
}

export interface DistWorld extends AccessWorld {
  signer: TestKeyPair
  coreSigner: TestKeyPair
  deps: DistDeps
  lifecycle: LifecycleDeps
  /** The release of `echo` as its repository lists it. */
  archive: (options?: EchoArchiveOptions) => EchoArchive
  catalog: (options?: PublishEcho) => BuiltCatalog & { archives: EchoArchive[] }
  publish: (options?: PublishEcho) => EchoArchive[]
}

const trusted = ({ keyId, publicKeyRawB64 }: TestKeyPair, trust: TrustedKey['trust']): TrustedKey => ({ keyId, publicKey: publicKeyRawB64, trust })

export async function startDistWorld(now: Date): Promise<DistWorld> {
  const access = await startAccessWorld(now)
  const signer = makeKeyPair('private-catalog-of-the-test')
  const coreSigner = makeKeyPair('another-core-of-the-test')
  const rings = [
    [PRIVATE_CATALOG_KEYS as TrustedKey[], trusted(signer, 'sandboxed')],
    [CORE_KEYS as TrustedKey[], trusted(coreSigner, 'core')],
  ] as const
  for (const [ring, key] of rings) ring.push(key)

  const archive = ({ release, ...options }: EchoArchiveOptions = {}): EchoArchive => {
    const version = String(options.manifest?.version ?? '1.0.0')
    return echoArchive({
      ...options,
      release: { url: `https://github.com/${ECHO_REPOSITORY}/releases/download/v${version}/${ECHO}-${version}.tar.gz`, ...release },
    })
  }

  const catalog: DistWorld['catalog'] = ({ versions = [{}], access: declared = 'private', accessHelp, runtime = 'sandboxed', closed: _closed, repository: _repository, ...rest } = {}) => {
    const archives = versions.map(archive)
    const built = buildCatalog({
      serial: 1, key: signer, source: ECHO_REPOSITORY, pluginId: ECHO, ...rest,
      releases: archives.map((a) => ({ ...a.release, pluginId: ECHO, displayName: 'Echo', access: declared, accessHelp, runtime })),
    })
    return { ...built, archives }
  }

  const deps: DistDeps = access.github.deps
  return {
    ...access,
    signer,
    coreSigner,
    deps,
    lifecycle: {
      loadCatalog: (source) => loadSourceCatalog(source, deps),
      fetchArchive: (url, source) => fetchSourceArchive(url, source, deps),
      originOf: (loaded) => originOf(loaded, deps),
      registrySkill: async () => null,
    },
    archive,
    catalog,
    publish: (options = {}) => {
      const { bytes, sigBytes, archives } = catalog(options)
      access.github.repositories[options.repository ?? ECHO_REPOSITORY] = {
        private: options.closed ?? (options.access ?? 'private') === 'private',
        files: { 'catalog.json': bytes, 'catalog.json.sig': sigBytes },
        releases: archives.map((a) => ({
          tag: `v${a.release.version}`, assets: { [a.release.url.slice(a.release.url.lastIndexOf('/') + 1)]: a.bytes },
        })),
      }
      return archives
    },
    close: async () => {
      for (const [ring, key] of rings) ring.splice(ring.indexOf(key), 1)
      forgetRecentCatalogs([ECHO, PLUGIN, OTHER].map(repositoryOf))
      await access.close()
    },
  }
}
