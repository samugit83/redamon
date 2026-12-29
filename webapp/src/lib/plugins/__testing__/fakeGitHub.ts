/**
 * GitHub's API and its asset host, as the client of a distribution repository sees them: a real
 * server on 127.0.0.1 behind the transport fetchRemote.ts takes for tests, so no test calls GitHub.
 *
 * It answers as GitHub was observed to: a private repository is a 404 without a token or with
 * another one, a token's end is a header, a file of a release is a redirect to a signed address on
 * another host. `requests` keeps every request with the host it was meant for, so a test can prove
 * where a credential went.
 */
import http, { type ClientRequest, type IncomingMessage, type RequestOptions } from 'node:http'
import type { FetchDeps } from '../fetchRemote'
import { startFakeServer, type FakeRequest, type FakeResponse } from './fakeHttpServer'

const PUBLIC_ADDRESS = '203.0.113.10'
export const FAKE_API_HOST = 'api.github.com'
export const FAKE_ASSET_HOST = 'release-assets.githubusercontent.com'

export interface FakeRepository {
  private: boolean
  /** Renamed or moved: GitHub redirects its old name to an address by number. */
  moved?: boolean
  /** Files of the default branch, by path. */
  files: Record<string, string | Buffer>
  releases: { tag: string; draft?: boolean; assets: Record<string, Buffer> }[]
}

export interface FakeToken {
  repositories: string[]
  /** As GitHub writes it; null for a token with no end. */
  endsAt: string | null
}

export interface FakeRequestSeen {
  host: string
  path: string
  headers: FakeRequest['headers']
}

export interface FakeGitHub {
  deps: FetchDeps
  repositories: Record<string, FakeRepository>
  tokens: Record<string, FakeToken>
  requests: FakeRequestSeen[]
  /** GitHub's own clock, sent as `Date`. */
  now: Date
  /** What the API answers instead of its routes; `offline` drops the connection. */
  outage: { status: number } | 'offline' | null
  /** Where a file of a release redirects to. */
  assetHost: string
}

const JSON_TYPE = { 'Content-Type': 'application/json; charset=utf-8' }
const notFound: FakeResponse = { status: 404, headers: JSON_TYPE, body: '{"message":"Not Found"}' }

export async function startFakeGitHub(): Promise<FakeGitHub> {
  const fake: FakeGitHub = {
    deps: {}, repositories: {}, tokens: {}, requests: [], now: new Date(), outage: null, assetHost: FAKE_ASSET_HOST,
  }

  const repositoryIds = (name: string) => {
    let id = 1000
    return fake.repositories[name].releases.map((r) => ({
      ...r, id: ++id, files: Object.entries(r.assets).map(([file, bytes]) => ({ id: ++id, file, bytes })),
    }))
  }

  function api(request: FakeRequest): FakeResponse {
    if (typeof fake.outage === 'object' && fake.outage) return { status: fake.outage.status, body: '{"message":"no"}' }
    const [root, owner, repo, ...rest] = request.path.slice(1).split('/').map(decodeURIComponent)
    const name = `${owner}/${repo}`
    const repository = root === 'repos' ? fake.repositories[name] : undefined
    const sent = /^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1]
    const token = sent === undefined ? undefined : fake.tokens[sent]
    if (sent !== undefined && !token) return { status: 401, headers: JSON_TYPE, body: '{"message":"Bad credentials"}' }
    if (!repository || (repository.private && !token?.repositories.includes(name))) return notFound
    const headers: Record<string, string> = token?.endsAt ? { 'github-authentication-token-expiration': token.endsAt } : {}

    if (repository.moved) return { status: 301, headers, redirect: `https://${FAKE_API_HOST}/repositories/1` }
    if (rest.length === 0) return { headers: { ...JSON_TYPE, ...headers }, body: JSON.stringify({ full_name: name, private: repository.private }) }
    if (rest[0] === 'contents') {
      const body = repository.files[rest.slice(1).join('/')]
      return body === undefined ? notFound : { headers, body }
    }
    if (rest[0] === 'releases' && rest.length === 1) {
      const size = Number(request.query.get('per_page') ?? 30)
      const page = Number(request.query.get('page') ?? 1)
      const releases = repositoryIds(name).slice((page - 1) * size, page * size).map((r) => ({
        id: r.id, tag_name: r.tag, draft: r.draft ?? false, prerelease: false, body: '',
        assets: r.files.map(({ id, file, bytes }) => ({ id, name: file, size: bytes.length, state: 'uploaded' })),
      }))
      return { headers: { ...JSON_TYPE, ...headers }, body: JSON.stringify(releases) }
    }
    if (rest[0] === 'releases' && rest[1] === 'assets' && request.headers.accept === 'application/octet-stream') {
      const file = repositoryIds(name).flatMap((r) => r.files).find((f) => String(f.id) === rest[2])
      return file ? { headers, redirect: `https://${fake.assetHost}/${name}/${file.id}?sig=signed` } : notFound
    }
    return notFound
  }

  function assets(request: FakeRequest): FakeResponse {
    const [owner, repo, id] = request.path.slice(1).split('/')
    const file = fake.repositories[`${owner}/${repo}`] && repositoryIds(`${owner}/${repo}`).flatMap((r) => r.files).find((f) => String(f.id) === id)
    return file && request.query.get('sig') === 'signed' ? { body: file.bytes } : { status: 403, body: 'denied' }
  }

  const server = await startFakeServer({}, {
    fallback: (request) => {
      const host = String(request.headers['x-fake-host'])
      const headers = { ...request.headers }
      delete headers['x-fake-host']
      fake.requests.push({ host, path: request.url, headers })
      const answer = host === FAKE_API_HOST ? api(request) : assets(request)
      return { ...answer, headers: { Date: fake.now.toUTCString(), ...answer.headers } }
    },
  })

  fake.deps = {
    resolve: async () => [{ address: PUBLIC_ADDRESS, family: 4 }],
    request: (options: RequestOptions, callback: (res: IncomingMessage) => void): ClientRequest => http.request({
      ...options,
      protocol: 'http:',
      headers: { ...(options.headers as Record<string, string>), 'x-fake-host': String(options.hostname) },
      port: fake.outage === 'offline' ? 1 : server.port,
      lookup: ((_host: string, o: { all?: boolean }, done: (...a: unknown[]) => void) =>
        (o?.all ? done(null, [{ address: '127.0.0.1', family: 4 }]) : done(null, '127.0.0.1', 4))) as never,
    }, callback),
  }
  return fake
}

/** A token of the right shape, different for each `name`. Never a real one. */
export function fakeToken(name = 'a'): string {
  return `github_pat_${name.padEnd(22, '0')}_${'Fake0Token'.repeat(5)}`
}
