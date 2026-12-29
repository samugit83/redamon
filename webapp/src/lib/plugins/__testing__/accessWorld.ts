/**
 * Private plugins under test: a vault key of the test's own, a fake GitHub with two plugins'
 * repositories, and the pasted key that opens them. The database is the caller's fakePrisma, since
 * `vi.mock('@/lib/prisma')` has to sit in the test file.
 */
import { makeVaultKey } from '@/lib/vault/__testing__/vaultKeyFile'
import { fakeToken, startFakeGitHub, type FakeGitHub } from './fakeGitHub'
import { closeAllFakeServers } from './fakeHttpServer'

export const PLUGIN = 'example'
export const OTHER = 'second'
export const repositoryOf = (id: string) => `redamon-dist/redamon-dist-${id}`

export function accessKey(token: string, ...ids: string[]): string {
  return `rdmk1.${Buffer.from(JSON.stringify({ r: ids.map(repositoryOf) })).toString('base64url')}.${token}`
}

export interface AccessWorld {
  github: FakeGitHub
  /** Issues a token on GitHub for these plugins and answers the key that carries it. */
  issue: (name: string, endsAt: string | null, ...ids: string[]) => { key: string; token: string }
  vault: ReturnType<typeof makeVaultKey>
  close: () => Promise<void>
}

export async function startAccessWorld(now: Date): Promise<AccessWorld> {
  const vault = makeVaultKey()
  const github = await startFakeGitHub()
  github.now = now
  for (const id of [PLUGIN, OTHER]) {
    github.repositories[repositoryOf(id)] = { private: true, files: {}, releases: [] }
  }
  return {
    github,
    vault,
    issue: (name, endsAt, ...ids) => {
      const token = fakeToken(name)
      github.tokens[token] = { repositories: ids.map(repositoryOf), endsAt }
      return { token, key: accessKey(token, ...ids) }
    },
    close: async () => {
      vault.remove()
      await closeAllFakeServers()
    },
  }
}
