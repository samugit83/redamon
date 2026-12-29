/**
 * The client of a distribution repository, against the fake GitHub: what ends access and what only
 * leaves it unknown, and that the token goes nowhere but GitHub's API.
 *
 * @vitest-environment node
 */
import { inspect } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { VaultError } from '@/lib/vault/crypto'

const readAccessToken = vi.hoisted(() => vi.fn())
vi.mock('./access/keyStore', () => ({ readAccessToken }))

import { FAKE_API_HOST, fakeToken, startFakeGitHub, type FakeGitHub } from './__testing__/fakeGitHub'
import { closeAllFakeServers } from './__testing__/fakeHttpServer'
import {
  DistRepoError, checkDistAccess, distApiBase, downloadAsset, listReleases, parseTokenEnd, readDistCatalog, tokenNeeded,
} from './distRepo'

const REPO = 'redamon-dist/redamon-dist-example'
const OPEN = 'redamon-dist/redamon-dist-open'
const TOKEN = fakeToken()
const WITH = { token: TOKEN }
const ARCHIVE = Buffer.from('the archive')

let github: FakeGitHub

beforeEach(async () => {
  github = await startFakeGitHub()
  github.now = new Date('2027-01-02T03:04:05Z')
  github.tokens[TOKEN] = { repositories: [REPO], endsAt: '2027-03-25 18:31:40 UTC' }
  const content = {
    files: { 'catalog.json': '{"serial":1}', 'catalog.json.sig': '{"keyId":"k"}' },
    releases: [{ tag: 'v1.0.0', assets: { 'example-1.0.0.tar.gz': ARCHIVE } }],
  }
  github.repositories[REPO] = { private: true, ...content }
  github.repositories[OPEN] = { private: false, ...content }
  readAccessToken.mockReset()
})
afterEach(closeAllFakeServers)

const failure = (p: Promise<unknown>) => p.then(() => { throw new Error('it was allowed') }, (e: unknown) => e as DistRepoError)

describe('the check of a repository', () => {
  it("records the key's end and GitHub's own clock", async () => {
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({
      result: 'ok', endDate: new Date('2027-03-25T18:31:40Z'), date: new Date('2027-01-02T03:04:05Z'),
    })
    expect(github.requests).toHaveLength(1)
    expect(github.requests[0]).toMatchObject({
      host: FAKE_API_HOST, path: `/repos/${REPO}`,
      headers: { authorization: `Bearer ${TOKEN}`, 'x-github-api-version': '2022-11-28' },
    })
  })

  it.each([
    ['a token GitHub no longer knows', () => { delete github.tokens[TOKEN] }],
    ['a token that lost this repository', () => { github.tokens[TOKEN].repositories = [] }],
  ])('has ended with %s', async (_what, change) => {
    change()
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({ result: 'ended', date: new Date('2027-01-02T03:04:05Z') })
  })

  it.each([403, 429, 500, 503])('is unknown when GitHub answers %i', async (status) => {
    github.outage = { status }
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({ result: 'unknown', reason: `http_${status}` })
  })

  it('is unknown without a network', async () => {
    github.outage = 'offline'
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({ result: 'unknown', reason: 'network_error' })
  })

  it('is unknown for a repository that moved: its new address is not followed', async () => {
    github.repositories[REPO].moved = true
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({ result: 'unknown', reason: 'host_not_allowed' })
    expect(github.requests).toHaveLength(1)
  })

  it('tells a token without an end from one whose end it can not read', async () => {
    github.tokens[TOKEN].endsAt = null
    expect(await checkDistAccess(REPO, WITH, github.deps)).toMatchObject({ result: 'ok', endDate: null })
    github.tokens[TOKEN].endsAt = 'some day'
    expect(await checkDistAccess(REPO, WITH, github.deps)).toEqual({ result: 'unknown', reason: 'end_date_unreadable' })
  })

  it('is unknown, and asks nobody, when the stored key can not be opened', async () => {
    readAccessToken.mockRejectedValue(new VaultError('vault_key_missing', 'no key file'))
    expect(await checkDistAccess(REPO, { accessKeyId: 'k1' }, github.deps)).toEqual({ result: 'unknown', reason: 'vault_key_missing' })
    expect(github.requests).toEqual([])
  })

  it('reads the stored key for exactly this repository', async () => {
    readAccessToken.mockResolvedValue(TOKEN)
    expect((await checkDistAccess(REPO, { accessKeyId: 'k1' }, github.deps)).result).toBe('ok')
    expect(readAccessToken).toHaveBeenCalledExactlyOnceWith({ accessKeyId: 'k1', repository: REPO })
  })
})

describe('the date a token ends, as GitHub writes it', () => {
  it.each([
    ['2027-03-25 18:31:40 UTC', '2027-03-25T18:31:40.000Z'],
    ['2027-03-25 18:31:40 +0200', '2027-03-25T16:31:40.000Z'],
    ['2027-03-25 18:31:40 -0530', '2027-03-26T00:01:40.000Z'],
  ])('%s', (text, iso) => expect(parseTokenEnd(text)?.toISOString()).toBe(iso))

  it.each([
    '', '2027-03-25', '2027-03-25T18:31:40Z', '2027-02-31 10:00:00 UTC', '2027-13-01 10:00:00 UTC', '2027-03-25 25:00:00 UTC',
    '2027-03-25 18:31:40', '2027-03-25 18:31:40 CET', '2027-03-25 18:31:40 +9999', ' 2027-03-25 18:31:40 UTC', '1806431500',
  ])('refuses %j', (text) => expect(parseTokenEnd(text)).toBeNull())
})

describe('the catalog', () => {
  it("is the file's exact bytes and its signature, with or without a token", async () => {
    for (const [repository, credential] of [[REPO, WITH], [OPEN, null]] as const) {
      const { bytes, sigBytes } = await readDistCatalog(repository, credential, github.deps)
      expect([bytes.toString(), sigBytes.toString()]).toEqual(['{"serial":1}', '{"keyId":"k"}'])
    }
    expect(github.requests.every((r) => r.headers.accept === 'application/vnd.github.raw')).toBe(true)
    expect(github.requests.slice(2).every((r) => r.headers.authorization === undefined)).toBe(true)
  })

  it('missing from a repository that answers is "no release yet", never the end of access', async () => {
    github.repositories[REPO].files = {}
    expect((await failure(readDistCatalog(REPO, WITH, github.deps))).code).toBe('no_release')
  })

  it('without its signature is not read as "no release yet"', async () => {
    delete github.repositories[REPO].files['catalog.json.sig']
    expect((await failure(readDistCatalog(REPO, WITH, github.deps))).code).toBe('not_found')
  })

  it('refused with the repository means access ended, or that a key is needed', async () => {
    delete github.tokens[TOKEN]
    expect((await failure(readDistCatalog(REPO, WITH, github.deps))).code).toBe('access_ended')
    expect((await failure(readDistCatalog(REPO, null, github.deps))).code).toBe('needs_key')
  })

  it('is unknown while GitHub does not answer', async () => {
    github.outage = { status: 429 }
    expect(await failure(readDistCatalog(REPO, WITH, github.deps))).toMatchObject({ code: 'unknown', reason: 'http_429' })
  })
})

describe('the releases', () => {
  it('are listed over every page, without the drafts', async () => {
    github.repositories[REPO].releases = Array.from({ length: 60 }, (_, i) => ({
      tag: `v1.0.${i}`, draft: i === 3, assets: { [`example-1.0.${i}.tar.gz`]: ARCHIVE },
    }))
    const releases = await listReleases(REPO, WITH, github.deps)
    expect(releases).toHaveLength(59)
    expect(releases[58]).toMatchObject({ tag: 'v1.0.59', assets: [{ name: 'example-1.0.59.tar.gz', size: ARCHIVE.length }] })
    expect(releases.some((r) => r.tag === 'v1.0.3')).toBe(false)
  })

  it('that can not be read are unknown', async () => {
    const deps = { ...github.deps, request: ((o, cb) => github.deps.request!({ ...o, path: `/repos/${REPO}` }, cb)) as typeof github.deps.request }
    expect(await failure(listReleases(REPO, WITH, deps))).toMatchObject({ code: 'unknown', reason: 'answer_unreadable' })
  })

  it('give a file from the asset host, which never sees the token', async () => {
    const [release] = await listReleases(REPO, WITH, github.deps)
    expect(await downloadAsset(REPO, release.assets[0].id, WITH, {}, github.deps)).toEqual(ARCHIVE)
    const [api, asset] = github.requests.slice(-2)
    expect([api.host, api.headers.authorization]).toEqual([FAKE_API_HOST, `Bearer ${TOKEN}`])
    expect(asset.host).not.toBe(FAKE_API_HOST)
    expect(JSON.stringify(asset)).not.toContain(TOKEN)
  })

  it('never give more bytes than the caller allows', async () => {
    const [release] = await listReleases(REPO, WITH, github.deps)
    expect(await failure(downloadAsset(REPO, release.assets[0].id, WITH, { maxBytes: 4 }, github.deps)))
      .toMatchObject({ code: 'unknown', reason: 'too_large' })
  })

  it('without that file are "not found"', async () => {
    expect((await failure(downloadAsset(REPO, 9, WITH, {}, github.deps))).code).toBe('not_found')
  })
})

describe('whether a repository needs a token', () => {
  it('is asked without one', async () => {
    expect(await tokenNeeded(REPO, github.deps)).toBe(true)
    expect(await tokenNeeded(OPEN, github.deps)).toBe(false)
    expect(github.requests.every((r) => r.headers.authorization === undefined)).toBe(true)
  })

  it('is no answer while GitHub gives none', async () => {
    github.outage = { status: 503 }
    expect((await failure(tokenNeeded(REPO, github.deps))).code).toBe('unknown')
  })
})

describe('what never happens', () => {
  it('a call to anything but a distribution repository of an allowed owner', async () => {
    for (const repository of ['someone/redamon-dist-example', 'redamon-dist/other', 'redamon-dist/redamon-dist-a/../..', '']) {
      await expect(readDistCatalog(repository, WITH, github.deps)).rejects.toThrow('not a distribution repository')
    }
    expect(github.requests).toEqual([])
  })

  it('a token in an error, whatever failed', async () => {
    const outages = [{ status: 401 }, { status: 404 }, { status: 500 }, 'offline'] as const
    for (const outage of outages) {
      github.outage = outage
      for (const call of [readDistCatalog(REPO, WITH, github.deps), listReleases(REPO, WITH, github.deps), downloadAsset(REPO, 1, WITH, {}, github.deps)]) {
        const e = await failure(call)
        expect(e).toBeInstanceOf(DistRepoError)
        expect(inspect(e, { depth: 9, showHidden: true })).not.toContain(TOKEN)
      }
    }
  })

  it("another base than GitHub's API", () => expect(distApiBase()).toBe('https://api.github.com'))
})
