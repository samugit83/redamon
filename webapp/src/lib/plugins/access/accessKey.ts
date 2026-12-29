import { DIST_OWNERS } from '@/lib/corePlugins/coreKeyring'
import { DIST_SOURCE_RE } from '../schemas/listing'

/**
 * The access key of a private plugin: the one string an administrator pastes.
 *
 *     rdmk1.<base64url of {"r":["<owner>/redamon-dist-<id>", …]}>.<GitHub token>
 *
 * The middle part names the repositories the token opens, so nobody types one. The token stays
 * literal, so GitHub's secret scanning still recognises a leaked key. The key is a credential: a
 * refusal names the part that failed and never repeats any of the input.
 */
export const ACCESS_KEY_MAX_BYTES = 2048
export const ACCESS_KEY_MAX_REPOSITORIES = 8
const PREFIX = 'rdmk1.'
/** GitHub documents the prefix of a fine-grained token but not its length, so the length is only bounded. */
export const DIST_TOKEN_RE = /^github_pat_[A-Za-z0-9_]{20,255}$/

export type AccessKeyPart = 'length' | 'prefix' | 'repositories' | 'owner' | 'token'

const REFUSALS: Record<AccessKeyPart, string> = {
  length: `This access key is longer than ${ACCESS_KEY_MAX_BYTES} characters.`,
  prefix: `This is not an access key: one starts with ${PREFIX}`,
  repositories: 'The part of this access key that names the plugins it opens cannot be read. Paste the whole key.',
  owner: 'This access key names a repository that RedAmon does not install plugins from.',
  token: 'The last part of this access key is not a GitHub fine-grained token. Paste the whole key.',
}

export class AccessKeyError extends Error {
  constructor(readonly part: AccessKeyPart) {
    super(REFUSALS[part])
    this.name = 'AccessKeyError'
  }
}

export interface ParsedAccessKey {
  repositories: string[]
  token: string
}

/** What is wrong with a repository as the source of a private plugin; null when nothing is. */
export function distRepositoryRefusal(repository: unknown): 'repositories' | 'owner' | null {
  if (typeof repository !== 'string' || !DIST_SOURCE_RE.test(repository)) return 'repositories'
  return DIST_OWNERS.includes(repository.slice(0, repository.indexOf('/'))) ? null : 'owner'
}

/** The plugin a distribution repository belongs to: its name carries the id. */
export function pluginIdOfRepository(repository: string): string {
  return repository.slice(repository.indexOf('/redamon-dist-') + '/redamon-dist-'.length)
}

function repositoriesIn(part: string): string[] {
  const text = Buffer.from(part, 'base64url').toString('utf8')
  let r: unknown
  try {
    r = (JSON.parse(text) as { r?: unknown } | null)?.r
  } catch {
    throw new AccessKeyError('repositories')
  }
  if (!Array.isArray(r) || r.length < 1 || r.length > ACCESS_KEY_MAX_REPOSITORIES || new Set(r).size !== r.length) {
    throw new AccessKeyError('repositories')
  }
  for (const repository of r) {
    const refusal = distRepositoryRefusal(repository)
    if (refusal) throw new AccessKeyError(refusal)
  }
  // One spelling per key: this refuses padding, other keys beside `r`, a repeated `r` and white space.
  if (Buffer.from(JSON.stringify({ r })).toString('base64url') !== part) throw new AccessKeyError('repositories')
  return r as string[]
}

export function parseAccessKey(value: unknown): ParsedAccessKey {
  if (typeof value !== 'string' || !value.startsWith(PREFIX)) throw new AccessKeyError('prefix')
  if (Buffer.byteLength(value) > ACCESS_KEY_MAX_BYTES) throw new AccessKeyError('length')
  const rest = value.slice(PREFIX.length)
  const dot = rest.indexOf('.')
  if (dot < 0) throw new AccessKeyError('token')
  const repositories = repositoriesIn(rest.slice(0, dot))
  const token = rest.slice(dot + 1)
  if (!DIST_TOKEN_RE.test(token)) throw new AccessKeyError('token')
  return { repositories, token }
}
