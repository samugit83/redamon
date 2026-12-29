/**
 * Core plugins under test: the fake GitHub and vault of accessWorld.ts, a Core key made for the test,
 * and the two volumes the webapp shares with the updater, as temporary folders. `updater` writes the
 * reports the real one writes (services/core_updater/core_updater/status.py).
 */
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { repositoryOf, startAccessWorld, type AccessWorld } from '@/lib/plugins/__testing__/accessWorld'
import { makeKeyPair, sign } from '@/lib/plugins/__testing__/ed25519'
import { writeTarGz } from '@/lib/plugins/__testing__/ustarWriter'
import type { TrustedKey } from '@/lib/plugins/keyring'

export interface PublishOptions {
  access?: 'public' | 'private'
  /** What the repository is, when it is not what the catalog says. */
  closed?: boolean
  versions?: string[]
  revoked?: string[]
  /** What the catalog says of itself, when it is not of this plugin. */
  catalogOf?: string
  /** The repository the catalog says it is for. */
  source?: string
  /** Changes a released archive after its hash was signed. */
  tamper?: (archive: Buffer) => Buffer
  accessHelp?: string
  /** Added to the package's core-plugin.json. */
  manifest?: object
  /** The versions that work with another RedAmon or plugin interface than the ones of today. */
  ranges?: Record<string, { redamon?: string; coreHooks?: string }>
}

export interface CoreWorld extends AccessWorld {
  key: TrustedKey
  keyId: string
  staging: string
  publish: (id: string, options?: PublishOptions) => void
  /** The staged operations, each with the names of its files. */
  staged: () => Record<string, string[]>
  request: (operationId: string) => unknown
  updater: { report: (operationId: string, facts: object) => void }
  sha256Of: (id: string, version: string) => string
}

export async function startCoreWorld(now: Date): Promise<CoreWorld> {
  const access = await startAccessWorld(now)
  const pair = makeKeyPair('core-of-the-test')
  const root = mkdtempSync(path.join(tmpdir(), 'core-world-'))
  const staging = path.join(root, 'staging')
  const status = path.join(root, 'status')
  mkdirSync(staging)
  mkdirSync(path.join(status, 'operations'), { recursive: true })
  const before = { CORE_STAGING_DIR: process.env.CORE_STAGING_DIR, CORE_STATUS_DIR: process.env.CORE_STATUS_DIR }
  Object.assign(process.env, { CORE_STAGING_DIR: staging, CORE_STATUS_DIR: status })

  const archiveOf = (id: string, version: string, manifest: object = {}) => writeTarGz({
    [`${id}/core-plugin.json`]: JSON.stringify({
      id, version, displayName: 'Example', coreHooks: '>=1.0.0 <2.0.0', redamon: '>=8.0.0 <9.0.0', ...manifest,
    }),
    [`${id}/python/agent/__init__.py`]: `VERSION = "${version}"\n`,
  })
  const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')

  return {
    ...access,
    key: { keyId: pair.keyId, publicKey: pair.publicKeyRawB64, trust: 'core' },
    keyId: pair.keyId,
    staging,
    publish: (id, { access: declared = 'private', closed = declared === 'private', versions = ['1.0.0'], revoked = [], catalogOf = id, source = repositoryOf(catalogOf), tamper = (a: Buffer) => a, accessHelp, manifest, ranges = {} } = {}) => {
      const archives = versions.map((version) => ({ version, bytes: archiveOf(catalogOf, version, { ...manifest, ...ranges[version] }) }))
      const catalog = Buffer.from(JSON.stringify({
        catalogVersion: 1, serial: 1, source, pluginId: catalogOf,
        plugins: [{
          id: catalogOf, displayName: 'Example', description: 'An example.', runtime: 'core', access: declared,
          ...(accessHelp ? { accessHelp } : {}),
          releases: archives.map(({ version, bytes }) => ({
            version, coreHooks: '>=1.0.0 <2.0.0', redamon: '>=8.0.0 <9.0.0', ...ranges[version], sha256: sha256(bytes), size: bytes.length,
          })),
        }],
        revoked: revoked.map((version) => ({ id: catalogOf, version, reason: 'broken' })),
      }))
      access.github.repositories[repositoryOf(id)] = {
        private: closed,
        files: {
          'catalog.json': catalog,
          'catalog.json.sig': JSON.stringify({ keyId: pair.keyId, sig: sign(catalog, pair.privateKey).toString('base64') }),
        },
        releases: archives.map(({ version, bytes }) => ({ tag: `v${version}`, assets: { [`${id}-${version}.tar.gz`]: tamper(bytes) } })),
      }
    },
    staged: () => Object.fromEntries(readdirSync(staging).map((o) => [o, readdirSync(path.join(staging, o)).sort()])),
    request: (operationId) => JSON.parse(readFileSync(path.join(staging, operationId, 'request.json'), 'utf8')),
    updater: {
      report: (operation, facts) => writeFileSync(path.join(status, 'operations', `${operation}.json`), JSON.stringify({
        startedAt: now.toISOString(), updatedAt: now.toISOString(), operation, state: 'running', step: 'checking', ...facts,
      })),
    },
    sha256Of: (id, version) => sha256(archiveOf(id, version)),
    close: async () => {
      for (const [name, value] of Object.entries(before)) {
        if (value === undefined) delete process.env[name]
        else process.env[name] = value
      }
      rmSync(root, { recursive: true, force: true })
      await access.close()
    },
  }
}
