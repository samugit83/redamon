/**
 * GET /api/version/check is public and asks GitHub, so its answer is cached per process: one
 * upstream check per hour per local version, shared by concurrent callers; a failed check is kept
 * for five minutes; CHANGELOG.md is downloaded and parsed only when a newer release exists. The 5 s
 * upstream timeout covers the body as well as the headers.
 *
 * Each test imports a fresh module, so the cache starts empty.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'

const h = vi.hoisted(() => ({
  localVersion: '8.0.3' as string | null,
  upstream: { VERSION: '8.0.3\n', 'CHANGELOG.md': '' } as Record<string, string | Error | number>,
  fetch: vi.fn(),
  parse: vi.fn(),
}))

vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>()
  const readFile = async (path: string) => {
    if (h.localVersion === null || !String(path).endsWith('VERSION')) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    return h.localVersion
  }
  return { ...actual, readFile, default: { ...actual, readFile } }
})

vi.mock('@/lib/parseChangelog', async (orig) => {
  const actual = await orig<typeof import('@/lib/parseChangelog')>()
  h.parse.mockImplementation(actual.parseChangelog)
  return { ...actual, parseChangelog: (raw: string) => h.parse(raw) }
})

const CHANGELOG = [
  '# Changelog',
  '',
  '## [8.1.0] - 2026-12-10',
  '',
  '### Added',
  '',
  '- The newest thing.',
  '',
  '## [8.0.4] - 2026-12-05',
  '',
  '### Fixed',
  '',
  '- A fix.',
  '',
  '## [8.0.3] - 2026-12-02',
  '',
  '### Fixed',
  '',
  '- Already installed.',
].join('\n')

const T0 = new Date('2026-12-02T10:00:00.000Z').getTime()
const MIN = 60_000

function upstreamPaths(): string[] {
  return h.fetch.mock.calls.map(([url]) => String(url).split('/').pop()!)
}

async function freshRoute() {
  vi.resetModules()
  return import('./route')
}

async function ask(route: { GET: () => Promise<Response> }) {
  const res = await route.GET()
  expect(res.status).toBe(200)
  return res.json()
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(T0)
  h.localVersion = '8.0.3'
  h.upstream = { VERSION: '8.0.3\n', 'CHANGELOG.md': CHANGELOG }
  h.fetch.mockReset()
  h.parse.mockClear()
  h.fetch.mockImplementation(async (url: string) => {
    const value = h.upstream[String(url).split('/').pop()!]
    if (value instanceof Error) throw value
    if (typeof value === 'number') return new Response('nope', { status: value })
    return new Response(value, { status: 200 })
  })
  vi.stubGlobal('fetch', h.fetch)
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('one upstream check per hour per local version', () => {
  test('repeated requests within the hour reuse the first answer', async () => {
    const route = await freshRoute()
    const first = await ask(route)
    expect(first).toEqual({ current_version: '8.0.3', latest_version: '8.0.3', changelog: [] })

    vi.setSystemTime(T0 + 59 * MIN)
    expect(await ask(route)).toEqual(first)
    expect(await ask(route)).toEqual(first)
    expect(upstreamPaths()).toEqual(['VERSION'])
  })

  test('after the hour the next request checks again and sees a new release', async () => {
    const route = await freshRoute()
    await ask(route)
    h.upstream.VERSION = '8.1.0'
    vi.setSystemTime(T0 + 60 * MIN + 1)
    const next = await ask(route)
    expect(next.latest_version).toBe('8.1.0')
    expect(upstreamPaths()).toEqual(['VERSION', 'VERSION', 'CHANGELOG.md'])
  })

  test('concurrent requests share one upstream check', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => { release = r })
    h.fetch.mockImplementationOnce(async () => {
      await gate
      return new Response('8.0.3', { status: 200 })
    })
    const route = await freshRoute()
    const answers = Promise.all(Array.from({ length: 5 }, () => ask(route)))
    release()
    const all = await answers
    expect(new Set(all.map((a) => JSON.stringify(a))).size).toBe(1)
    expect(h.fetch).toHaveBeenCalledTimes(1)
  })

  test('a new local version is a new key: it is checked at once, not served the old answer', async () => {
    h.upstream.VERSION = '8.0.4'
    const route = await freshRoute()
    expect((await ask(route)).changelog.map((e: { version: string }) => e.version)).toEqual(['8.1.0', '8.0.4'])

    h.localVersion = '8.0.4'
    const after = await ask(route)
    expect(after).toEqual({ current_version: '8.0.4', latest_version: '8.0.4', changelog: [] })
    expect(upstreamPaths()).toEqual(['VERSION', 'CHANGELOG.md', 'VERSION'])
  })
})

describe('CHANGELOG.md only when a newer release exists', () => {
  test('up to date: the changelog is neither downloaded nor parsed', async () => {
    await ask(await freshRoute())
    expect(upstreamPaths()).toEqual(['VERSION'])
    expect(h.parse).not.toHaveBeenCalled()
  })

  test('a local build ahead of upstream is not "newer": no changelog', async () => {
    h.localVersion = '9.0.0'
    expect(await ask(await freshRoute())).toEqual({ current_version: '9.0.0', latest_version: '8.0.3', changelog: [] })
    expect(upstreamPaths()).toEqual(['VERSION'])
  })

  test('newer: the entries after the local version, newest first, parsed once for every caller', async () => {
    h.upstream.VERSION = '8.1.0\n'
    const route = await freshRoute()
    const body = await ask(route)
    expect(body.current_version).toBe('8.0.3')
    expect(body.latest_version).toBe('8.1.0')
    expect(body.changelog).toEqual([
      { version: '8.1.0', date: '2026-12-10', sections: [{ title: 'Added', items: ['The newest thing.'] }] },
      { version: '8.0.4', date: '2026-12-05', sections: [{ title: 'Fixed', items: ['A fix.'] }] },
    ])
    await ask(route)
    await ask(route)
    expect(upstreamPaths()).toEqual(['VERSION', 'CHANGELOG.md'])
    expect(h.parse).toHaveBeenCalledTimes(1)
  })
})

describe('a failed upstream fetch is cached for five minutes', () => {
  test('a network failure answers the local version alone and is not retried per request', async () => {
    h.upstream.VERSION = new Error('getaddrinfo ENOTFOUND raw.githubusercontent.com')
    const route = await freshRoute()
    expect(await ask(route)).toEqual({ current_version: '8.0.3', latest_version: null, changelog: [] })
    vi.setSystemTime(T0 + 4 * MIN)
    await ask(route)
    expect(h.fetch).toHaveBeenCalledTimes(1)

    h.upstream.VERSION = '8.1.0'
    vi.setSystemTime(T0 + 5 * MIN + 1)
    expect((await ask(route)).latest_version).toBe('8.1.0')
    expect(upstreamPaths()).toEqual(['VERSION', 'VERSION', 'CHANGELOG.md'])
  })

  test('an HTTP error is a failure too', async () => {
    h.upstream.VERSION = 503
    const route = await freshRoute()
    expect((await ask(route)).latest_version).toBeNull()
    await ask(route)
    expect(h.fetch).toHaveBeenCalledTimes(1)
  })

  test('a failed changelog keeps the new version but is retried after five minutes, not an hour', async () => {
    h.upstream.VERSION = '8.1.0'
    h.upstream['CHANGELOG.md'] = 502
    const route = await freshRoute()
    expect(await ask(route)).toEqual({ current_version: '8.0.3', latest_version: '8.1.0', changelog: [] })
    vi.setSystemTime(T0 + 4 * MIN)
    await ask(route)
    expect(upstreamPaths()).toEqual(['VERSION', 'CHANGELOG.md'])

    h.upstream['CHANGELOG.md'] = CHANGELOG
    vi.setSystemTime(T0 + 5 * MIN + 1)
    expect((await ask(route)).changelog).toHaveLength(2)
  })

  test('no VERSION file answers 0.0.0, as before', async () => {
    h.localVersion = null
    expect((await ask(await freshRoute())).current_version).toBe('0.0.0')
  })
})

describe('the upstream timeout covers the body (W1 review, finding 8)', () => {
  test('a body that stalls after its headers is aborted at 5 s: the check answers without it', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
    vi.setSystemTime(T0)
    h.fetch.mockImplementation(async (_url: string, init?: RequestInit) => {
      // Headers at once, then a body that never comes; the platform's fetch errors it when aborted.
      const body = new ReadableStream({
        start(controller) {
          init?.signal?.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')))
        },
      })
      return new Response(body, { status: 200 })
    })
    const route = await freshRoute()
    let answered: unknown = null
    void ask(route).then((a) => { answered = a })

    await vi.advanceTimersByTimeAsync(4_999)
    expect(answered).toBeNull()
    await vi.advanceTimersByTimeAsync(1)
    await vi.waitFor(() => expect(answered).toEqual({ current_version: '8.0.3', latest_version: null, changelog: [] }))
  })
})
