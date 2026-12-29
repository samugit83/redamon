/**
 * Where a credential may go: to GitHub's API on the first hop of a `dist` call, and nowhere else.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { startFakeGitHub, FAKE_API_HOST, FAKE_ASSET_HOST, type FakeGitHub } from './__testing__/fakeGitHub'
import { closeAllFakeServers } from './__testing__/fakeHttpServer'
import { FetchRemoteError, fetchRemote } from './fetchRemote'

const REPO = 'redamon-dist/redamon-dist-example'
const SECRET = { Authorization: 'Bearer first-hop-only' }
const ASSET = `https://${FAKE_API_HOST}/repos/${REPO}/releases/assets/1002`
const OCTETS = 'application/octet-stream'

let github: FakeGitHub

beforeEach(async () => {
  github = await startFakeGitHub()
  github.tokens['first-hop-only'] = { repositories: [REPO], endsAt: '2027-03-25 18:31:40 UTC' }
  github.repositories[REPO] = {
    private: true, files: { 'catalog.json': '{}' }, releases: [{ tag: 'v1.0.0', assets: { 'a.tar.gz': Buffer.from('bytes') } }],
  }
})
afterEach(async () => {
  delete process.env.PLUGINS_DOWNLOAD_HOSTS
  await closeAllFakeServers()
})

const failure = (p: Promise<unknown>) => p.then(() => { throw new Error('it was allowed') }, (e: unknown) => e as FetchRemoteError)

describe('a dist call', () => {
  it('sends its headers to the API and follows the redirect without them', async () => {
    const got = await fetchRemote(ASSET, { kind: 'dist', accept: OCTETS, firstHopHeaders: SECRET }, github.deps)
    expect(got.bytes.toString()).toBe('bytes')
    expect(github.requests.map((r) => [r.host, r.headers.authorization, r.headers.accept])).toEqual([
      [FAKE_API_HOST, SECRET.Authorization, OCTETS],
      [FAKE_ASSET_HOST, undefined, OCTETS],
    ])
  })

  it.each([
    ['nothing', undefined],
    ['another host only', 'mirror.example.com'],
  ])('reaches the API with PLUGINS_DOWNLOAD_HOSTS naming %s', async (_what, hosts) => {
    if (hosts) process.env.PLUGINS_DOWNLOAD_HOSTS = hosts
    const got = await fetchRemote(`https://${FAKE_API_HOST}/repos/${REPO}`, { kind: 'dist', firstHopHeaders: SECRET }, github.deps)
    expect(JSON.parse(got.bytes.toString()).full_name).toBe(REPO)
  })

  it.each([
    ['a host the list adds', 'https://mirror.example.com/x', 'host_not_allowed'],
    ["GitHub's own site", 'https://github.com/x', 'host_not_allowed'],
    ['a host that only looks like the API', 'https://api.github.com.example.com/x', 'host_not_allowed'],
    ['plain http', `http://${FAKE_API_HOST}/x`, 'not_https'],
    ['another port', `https://${FAKE_API_HOST}:8443/x`, 'bad_url'],
    ['a credential in the address', `https://a:b@${FAKE_API_HOST}/x`, 'bad_url'],
  ])('never starts at %s', async (_what, url, code) => {
    process.env.PLUGINS_DOWNLOAD_HOSTS = 'mirror.example.com,github.com'
    expect((await failure(fetchRemote(url, { kind: 'dist', firstHopHeaders: SECRET }, github.deps))).code).toBe(code)
    expect(github.requests).toEqual([])
  })

  it('is redirected only to a host of the list, and never back to the API', async () => {
    github.assetHost = 'elsewhere.example.com'
    const off = await failure(fetchRemote(ASSET, { kind: 'dist', accept: OCTETS, firstHopHeaders: SECRET }, github.deps))
    expect([off.code, off.hop]).toEqual(['host_not_allowed', 1])
    github.assetHost = FAKE_API_HOST
    const api = await failure(fetchRemote(ASSET, { kind: 'dist', accept: OCTETS, firstHopHeaders: SECRET }, github.deps))
    expect(api.code).toBe('host_not_allowed')
    expect(github.requests.every((r) => r.host === FAKE_API_HOST && r.path.startsWith('/repos/'))).toBe(true)
  })

  it('answers the two headers it keeps, of the hop that answered', async () => {
    github.now = new Date('2027-01-02T03:04:05Z')
    const repo = await fetchRemote(`https://${FAKE_API_HOST}/repos/${REPO}`, { kind: 'dist', firstHopHeaders: SECRET }, github.deps)
    expect(repo.headers).toEqual({ date: 'Sat, 02 Jan 2027 03:04:05 GMT', tokenExpiration: '2027-03-25 18:31:40 UTC' })
    const asset = await fetchRemote(ASSET, { kind: 'dist', accept: OCTETS, firstHopHeaders: SECRET }, github.deps)
    expect(asset.headers.tokenExpiration).toBeNull()
  })

  it('says which hop refused, so a refused file is not mistaken for a refused key', async () => {
    const first = await failure(fetchRemote(`https://${FAKE_API_HOST}/repos/${REPO}`, { kind: 'dist' }, github.deps))
    expect([first.status, first.hop]).toEqual([404, 0])
    github.repositories[REPO].releases[0].assets = { 'a.tar.gz': Buffer.from('bytes') }
    github.assetHost = 'objects.githubusercontent.com'
    const deps = { ...github.deps, request: ((o, cb) => github.deps.request!({ ...o, path: String(o.path).replace('sig=signed', '') }, cb)) as typeof github.deps.request }
    const second = await failure(fetchRemote(ASSET, { kind: 'dist', accept: OCTETS, firstHopHeaders: SECRET }, deps))
    expect([second.status, second.hop]).toEqual([403, 1])
  })

  it('keeps headers and bodies out of every error', async () => {
    github.outage = { status: 500 }
    const e = await failure(fetchRemote(`https://${FAKE_API_HOST}/repos/${REPO}`, { kind: 'dist', firstHopHeaders: SECRET }, github.deps))
    expect(JSON.stringify([e, e.message, e.stack, Object.values(e)])).not.toMatch(/first-hop-only|message\\":\\"no/)
  })
})

describe('every other call', () => {
  it.each(['catalog', 'archive', 'icon'] as const)('of kind %s may not send a header of its own', async (kind) => {
    await expect(fetchRemote('https://github.com/x', { kind, firstHopHeaders: SECRET }, github.deps)).rejects.toThrow(TypeError)
    expect(github.requests).toEqual([])
  })

  it('may not reach the API, which only the dist kind starts at', async () => {
    const e = await failure(fetchRemote(`https://${FAKE_API_HOST}/x`, { kind: 'catalog' }, github.deps))
    expect(e.code).toBe('host_not_allowed')
  })
})
