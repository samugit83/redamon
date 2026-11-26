/**
 * @vitest-environment node
 *
 * The mute-rule apply counts the open fix items that may relate by host
 * (CypherFix bug 2). Triage stores a remediation's hosts as strings; this count
 * read only `{name, ip, url}` objects, so a host never matched and the apply
 * modal said no fix item was affected.
 *
 * Run: npx vitest run src/lib/nodeFilters/server.relatedRemediations.test.ts
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

const h = vi.hoisted(() => ({ rows: [] as Array<{ cveIds: string[]; affectedAssets: unknown }>, where: null as unknown }))

vi.mock('@/lib/prisma', () => ({
  default: {
    remediation: {
      findMany: async ({ where }: { where: unknown }) => {
        h.where = where
        return h.rows
      },
    },
  },
}))
vi.mock('@/lib/nodeFilterRun', () => ({ findLiveNodeFilterRun: vi.fn() }))

const { relatedRemediationCount } = await import('./server')

beforeEach(() => {
  h.rows = []
  h.where = null
})

describe('relatedRemediationCount', () => {
  test('a host stored as a string matches', async () => {
    h.rows = [{ cveIds: [], affectedAssets: ['app.example.test', 'api.example.test'] }]
    expect(await relatedRemediationCount('p1', { hosts: ['API.example.test'] })).toBe(1)
  })

  test('an object row an older run stored still matches by its name', async () => {
    h.rows = [{ cveIds: [], affectedAssets: [{ type: 'subdomain', name: 'old.example.test' }] }]
    expect(await relatedRemediationCount('p1', { hosts: ['old.example.test'] })).toBe(1)
  })

  test.each([
    ['its ip', '192.0.2.5'],
    ['its url', 'portal.example.test'],
    ['its name', 'web'],
  ])('an object row matches on %s, not only on the label it shows', async (_what, host) => {
    h.rows = [{ cveIds: [], affectedAssets: [
      { type: 'ip', name: 'web', ip: '192.0.2.5', url: 'https://portal.example.test/' },
    ] }]
    expect(await relatedRemediationCount('p1', { hosts: [host] })).toBe(1)
  })

  test('an unrelated host and an unrelated CVE do not count', async () => {
    h.rows = [{ cveIds: ['CVE-2021-0001'], affectedAssets: ['app.example.test'] }]
    expect(await relatedRemediationCount('p1', { hosts: ['other.example.test'], cves: ['CVE-2021-9999'] })).toBe(0)
  })

  test('each remediation counts once, by host or by CVE, and only open ones are read', async () => {
    h.rows = [
      { cveIds: ['CVE-2021-0001'], affectedAssets: ['app.example.test'] },
      { cveIds: [], affectedAssets: ['app.example.test'] },
      { cveIds: ['cve-2021-0001'], affectedAssets: 'not a list' },
    ]
    expect(await relatedRemediationCount('p1', { hosts: ['app.example.test'], cves: ['CVE-2021-0001'] })).toBe(3)
    expect(h.where).toEqual({ projectId: 'p1', status: { notIn: ['resolved', 'dismissed', 'no_fix'] } })
  })
})
