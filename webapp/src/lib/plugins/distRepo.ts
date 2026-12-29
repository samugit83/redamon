import { z } from 'zod'
import { distRepositoryRefusal } from './access/accessKey'
import { readAccessToken } from './access/keyStore'
import { DIST_API_HOST, FetchRemoteError, archiveMaxBytes, fetchRemote, parseHttpDate, type FetchDeps, type FetchResult } from './fetchRemote'
import { VaultError } from '@/lib/vault/crypto'

/**
 * The client of a plugin's distribution repository on GitHub, and the only code that sends an
 * access key's token anywhere: to GitHub's API, on the first hop of each call.
 *
 * Only the repository's own 401 or 404 means that access ended. Everything else (another status, a
 * refusal of fetchRemote.ts, an answer that can't be read) is `unknown`, and the end date on record
 * goes on deciding. An error here names the repository and a reason code, never a header or a body.
 */
const API_VERSION = '2022-11-28'
const ASSET_TIMEOUT_MS = 120_000
const RELEASES_PER_PAGE = 50
const RELEASE_PAGES_MAX = 10
const RELEASE_PAGE_MAX_BYTES = 4_194_304

export function distApiBase(): string {
  return `https://${DIST_API_HOST}`
}

/** A stored key, a token that is being checked before it is stored, or none for a public repository. */
export type DistCredential = { accessKeyId: string } | { token: string } | null

export type DistAccess =
  /** `endDate` null: GitHub names no end for this token. `date` is GitHub's own clock. */
  | { result: 'ok'; endDate: Date | null; date: Date | null }
  | { result: 'ended'; date: Date | null }
  | { result: 'unknown'; reason: string }

export type DistErrorCode =
  | 'access_ended'
  /** No key was used, and the repository doesn't exist or needs one. */
  | 'needs_key'
  | 'no_release'
  | 'not_found'
  | 'unknown'

const MESSAGES: Record<DistErrorCode, string> = {
  access_ended: 'GitHub no longer accepts this access key for the repository.',
  needs_key: "The repository doesn't exist, or it needs an access key.",
  no_release: 'The repository has no release yet.',
  not_found: 'The repository has no such file or release.',
  unknown: 'The repository could not be read.',
}

export class DistRepoError extends Error {
  constructor(
    readonly code: DistErrorCode,
    readonly repository: string,
    /** Why an `unknown` is unknown, as a code. */
    readonly reason?: string,
  ) {
    super(`${repository}: ${MESSAGES[code]}${reason ? ` (${reason})` : ''}`)
    this.name = 'DistRepoError'
  }
}

export interface DistRelease {
  id: number
  tag: string
  assets: { id: number; name: string; size: number }[]
}

const TOKEN_END = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) (UTC|[+-]\d{4})$/

/** `2027-03-25 18:31:40 UTC` or `… +0200`, as GitHub writes a token's end; null for anything else. */
export function parseTokenEnd(value: string): Date | null {
  const m = TOKEN_END.exec(value)
  if (!m) return null
  const [, year, month, day, hour, minute, second, zone] = m
  const written = `${year}-${month}-${day}T${hour}:${minute}:${second}`
  const asUtc = new Date(`${written}Z`)
  // Date rolls 31 February over to March: the text must be the date it reads as.
  if (Number.isNaN(asUtc.getTime()) || !asUtc.toISOString().startsWith(written)) return null
  return zone === 'UTC' ? asUtc : validDate(`${written}${zone.slice(0, 3)}:${zone.slice(3)}`)
}

function validDate(text: string): Date | null {
  const date = new Date(text)
  return Number.isNaN(date.getTime()) ? null : date
}

const reasonOf = (e: FetchRemoteError) => (e.status === undefined ? e.code : `http_${e.status}`)
/** The asked URL itself answered that the token may not see it, or that it isn't there. */
const refused = (e: FetchRemoteError) => e.hop === 0 && (e.status === 401 || e.status === 404)

function url(repository: string, path: readonly string[], query = ''): string {
  const refusal = distRepositoryRefusal(repository)
  if (refusal) throw new Error(`not a distribution repository (${refusal})`)
  return `${distApiBase()}/${['repos', ...repository.split('/'), ...path].map(encodeURIComponent).join('/')}${query}`
}

interface Call {
  path?: readonly string[]
  query?: string
  accept?: string
  maxBytes?: number
  timeoutMs?: number
}

class Repository {
  // A private field, so that a printed Repository can't show the token.
  readonly #token: string | null

  private constructor(readonly name: string, token: string | null, private readonly deps: FetchDeps) {
    this.#token = token
  }

  static async open(name: string, credential: DistCredential, deps: FetchDeps): Promise<Repository> {
    if (credential === null || 'token' in credential) return new Repository(name, credential?.token ?? null, deps)
    try {
      return new Repository(name, await readAccessToken({ accessKeyId: credential.accessKeyId, repository: name }), deps)
    } catch (e) {
      // A key that can't be opened here says nothing about what GitHub would answer.
      if (e instanceof VaultError) throw new DistRepoError('unknown', name, e.code)
      throw e
    }
  }

  get({ path = [], query, accept = 'application/vnd.github+json', ...limits }: Call): Promise<FetchResult> {
    return fetchRemote(url(this.name, path, query), {
      kind: 'dist',
      accept,
      firstHopHeaders: {
        'X-GitHub-Api-Version': API_VERSION,
        ...(this.#token === null ? {} : { Authorization: `Bearer ${this.#token}` }),
      },
      ...limits,
    }, this.deps)
  }

  async access(): Promise<DistAccess> {
    let answer: FetchResult
    try {
      answer = await this.get({})
    } catch (e) {
      if (!(e instanceof FetchRemoteError)) throw e
      return refused(e) ? { result: 'ended', date: e.answeredAt } : { result: 'unknown', reason: reasonOf(e) }
    }
    const { date, tokenExpiration } = answer.headers
    const endDate = tokenExpiration === null ? null : parseTokenEnd(tokenExpiration)
    if (tokenExpiration !== null && endDate === null) return { result: 'unknown', reason: 'end_date_unreadable' }
    return { result: 'ok', endDate, date: parseHttpDate(date) }
  }

  /** `get`, with a refusal told apart by asking the repository itself: `missing` when that one answers. */
  async read(call: Call, missing: 'no_release' | 'not_found'): Promise<FetchResult> {
    try {
      return await this.get(call)
    } catch (e) {
      if (!(e instanceof FetchRemoteError)) throw e
      if (!refused(e)) throw new DistRepoError('unknown', this.name, reasonOf(e))
      const access = await this.access()
      if (access.result === 'ended') throw new DistRepoError(this.#token === null ? 'needs_key' : 'access_ended', this.name)
      if (access.result === 'unknown') throw new DistRepoError('unknown', this.name, access.reason)
      if (e.status === 404) throw new DistRepoError(missing, this.name)
      throw new DistRepoError('unknown', this.name, reasonOf(e))
    }
  }
}

/** One small call: does this key still open the repository, and until when? */
export async function checkDistAccess(repository: string, credential: DistCredential, deps: FetchDeps = {}): Promise<DistAccess> {
  try {
    return await (await Repository.open(repository, credential, deps)).access()
  } catch (e) {
    if (e instanceof DistRepoError) return { result: 'unknown', reason: e.reason ?? e.code }
    throw e
  }
}

/** The signed catalog's exact bytes and its signature file. Verifying them is the caller's. */
export async function readDistCatalog(
  repository: string, credential: DistCredential, deps: FetchDeps = {},
): Promise<{ bytes: Buffer; sigBytes: Buffer }> {
  const repo = await Repository.open(repository, credential, deps)
  const file = (name: string, missing: 'no_release' | 'not_found') =>
    repo.read({ path: ['contents', name], accept: 'application/vnd.github.raw' }, missing)
  const { bytes } = await file('catalog.json', 'no_release')
  const { bytes: sigBytes } = await file('catalog.json.sig', 'not_found')
  return { bytes, sigBytes }
}

const releasesPage = z.array(z.object({
  id: z.number().int().positive(),
  tag_name: z.string().min(1).max(200),
  draft: z.boolean(),
  assets: z.array(z.object({
    id: z.number().int().positive(),
    name: z.string().min(1).max(255),
    size: z.number().int().min(0),
  })),
}))

/** Every published release with its files, newest first as GitHub lists them. */
export async function listReleases(repository: string, credential: DistCredential, deps: FetchDeps = {}): Promise<DistRelease[]> {
  const repo = await Repository.open(repository, credential, deps)
  const out: DistRelease[] = []
  for (let page = 1; page <= RELEASE_PAGES_MAX; page++) {
    const { bytes } = await repo.read(
      { path: ['releases'], query: `?per_page=${RELEASES_PER_PAGE}&page=${page}`, maxBytes: RELEASE_PAGE_MAX_BYTES }, 'not_found')
    let releases: z.infer<typeof releasesPage>
    try {
      releases = releasesPage.parse(JSON.parse(bytes.toString('utf8')))
    } catch {
      throw new DistRepoError('unknown', repository, 'answer_unreadable')
    }
    out.push(...releases.filter((r) => !r.draft).map((r) => ({
      id: r.id, tag: r.tag_name, assets: r.assets.map(({ id, name, size }) => ({ id, name, size })),
    })))
    if (releases.length < RELEASES_PER_PAGE) return out
  }
  return out
}

/** A release file's bytes. GitHub redirects to its asset host, which is asked without the token. */
export async function downloadAsset(
  repository: string, assetId: number, credential: DistCredential, limits: { maxBytes?: number } = {}, deps: FetchDeps = {},
): Promise<Buffer> {
  const repo = await Repository.open(repository, credential, deps)
  const { bytes } = await repo.read({
    path: ['releases', 'assets', String(assetId)],
    accept: 'application/octet-stream',
    maxBytes: limits.maxBytes ?? archiveMaxBytes(),
    timeoutMs: ASSET_TIMEOUT_MS,
  }, 'not_found')
  return bytes
}

/** The bytes of a file by its name, whichever release holds it; null when none does. */
export async function downloadReleaseFile(
  repository: string, name: string, credential: DistCredential, limits: { maxBytes?: number } = {}, deps: FetchDeps = {},
): Promise<Buffer | null> {
  const asset = (await listReleases(repository, credential, deps)).flatMap((r) => r.assets).find((a) => a.name === name)
  return asset ? downloadAsset(repository, asset.id, credential, limits, deps) : null
}

/**
 * Whether the repository is closed to a call without a token, for the comparison with the catalog's
 * `access`. Asked when a person pastes a key, installs or updates, never by the daily check.
 */
export async function tokenNeeded(repository: string, deps: FetchDeps = {}): Promise<boolean> {
  const access = await (await Repository.open(repository, null, deps)).access()
  if (access.result === 'unknown') throw new DistRepoError('unknown', repository, access.reason)
  return access.result === 'ended'
}
