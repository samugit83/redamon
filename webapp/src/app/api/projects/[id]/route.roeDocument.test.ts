/**
 * GET and PUT /api/projects/[id] never read the Rules of Engagement document (up to 9 MB): every
 * read of a whole row passes `omit: { roeDocumentData: true }`, and what each caller receives is
 * byte for byte what it received when the read still carried the bytes. That matters most for the
 * service callers: the agent's settings fetch (and only it) carries the approved skill-text
 * overrides, the scanner reads the scan view, text-to-cypher the user skills.
 *
 * The Prisma double answers a whole-row read either as Prisma does with the omit, or as the read
 * before it did (the bytes included, whatever was asked), so a test can compare the two.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const MASTER = 'm'.repeat(40)
const SCANNER = 's'.repeat(40)

const h = vi.hoisted(() => ({
  honorOmit: true,
  reads: [] as { op: string; args: Record<string, unknown> }[],
  row: {} as Record<string, unknown>,
  resolveOverrides: vi.fn(),
  audit: vi.fn(),
}))

function answerRow(args: Record<string, unknown> | undefined): Record<string, unknown> {
  const select = args?.select as Record<string, boolean> | undefined
  if (select) return Object.fromEntries(Object.keys(select).filter(k => select[k]).map(k => [k, h.row[k]]))
  const omit = (args?.omit ?? {}) as Record<string, boolean>
  if (!h.honorOmit) return { ...h.row }
  return Object.fromEntries(Object.entries(h.row).filter(([k]) => !omit[k]))
}

vi.mock('@/lib/prisma', () => {
  const project = {
    findUnique: async (args: Record<string, unknown>) => {
      h.reads.push({ op: 'findUnique', args })
      return answerRow(args)
    },
    update: async (args: { data: Record<string, unknown> } & Record<string, unknown>) => {
      h.reads.push({ op: 'update', args })
      Object.assign(h.row, args.data)
      return answerRow(args)
    },
    updateMany: async (args: { data: Record<string, unknown> }) => {
      Object.assign(h.row, args.data)
      return { count: 1 }
    },
  }
  const client = {
    project,
    userAttackSkill: { findMany: async () => [{ id: 'us-1', name: 'Mine', description: '', content: 'c', lineageRootId: null, version: null }] },
    userSettings: { findUnique: async () => ({ mcpServers: [] }) },
    $transaction: async (fn: (tx: unknown) => Promise<unknown>) => fn(client),
  }
  return { default: client }
})
vi.mock('@/lib/plugins/overrides', () => ({ resolveForProject: (...a: unknown[]) => h.resolveOverrides(...a) }))
vi.mock('@/lib/audit', () => ({ writeAudit: (...a: unknown[]) => h.audit(...a) }))
vi.mock('@/lib/tradecraft/projectChoices', async (orig) => ({
  ...(await orig<typeof import('@/lib/tradecraft/projectChoices')>()),
  offIdsForProject: async () => [],
  writeProjectChoices: async () => [],
}))
vi.mock('@/lib/graphSeedDomains', async (orig) => ({
  ...(await orig<typeof import('@/lib/graphSeedDomains')>()),
  seedProjectDomains: vi.fn(async () => true),
}))
vi.mock('@/app/api/graph/neo4j', () => ({ getGraphSession: () => ({ run: vi.fn(), close: vi.fn() }) }))
vi.mock('@/lib/graphWriters', () => ({ describeScanWriters: async () => null }))
vi.mock('@/lib/orchestrator', () => ({ orchestratorFetch: vi.fn() }))
vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', async () => {
  const actual = await vi.importActual<typeof import('@/lib/access')>('@/lib/access')
  return { ...actual, requireEffectiveUser: async () => ({ userId: 'owner-1' }) }
})

import { GET, PUT } from './route'
import { mintJobCredential } from '@/lib/authz/machineCredential'

const OVERRIDES = {
  'path_traversal/payload_reference': {
    value: 'text', baseSha256: 'a'.repeat(64), overrideId: 'ov-1', changeSetId: 'cs-1', revision: 2, pluginId: 'fixture-plugin',
  },
}
const LOADED_AT = new Date('2026-11-30T10:00:00.000Z')

function storedRow(): Record<string, unknown> {
  return {
    id: 'proj-1', userId: 'owner-1', name: 'P', description: null,
    targetDomain: 'example.com', subdomainList: [], ipMode: false, targetIps: ['192.0.2.10'],
    domainBatchMode: false, domainBatchHosts: [], domainBatchGroups: null,
    attackSkillConfig: { builtIn: {}, user: { 'us-1': true } },
    graphqlAuthValue: 'owner-only-secret',
    roeRawText: 'the engagement text', roeDocumentName: 'roe.pdf', roeDocumentMimeType: 'application/pdf',
    roeDocumentData: Buffer.from('%PDF-1.7 the document bytes'),
    updatedAt: LOADED_AT,
    user: { id: 'owner-1', name: 'Owner', email: 'owner@example.com' },
    authProfile: null, nodeFilter: null, nodeFilterExemptions: [], tradecraftChoices: [],
  }
}

const params = { params: Promise.resolve({ id: 'proj-1' }) }

function get(query: string, key?: string): NextRequest {
  const job: Record<string, string> = key === SCANNER
    ? { 'x-redamon-job': mintJobCredential({ tenant: 'owner-1', projectId: 'proj-1' }) }
    : {}
  return new NextRequest(`http://x/api/projects/proj-1${query}`,
    key === undefined ? {} : { headers: { 'x-internal-key': key, ...job } })
}

function put(body: Record<string, unknown>): Promise<Response> {
  return PUT(new NextRequest('http://x/api/projects/proj-1', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  }), params)
}

/** The reads that return a whole row: neither a narrow `select` nor the guard's {id, userId}. */
function wholeRowReads() {
  return h.reads.filter(r => !r.args.select)
}

/** The body as the read without the omit produced it, and as the read with it produces it. */
async function bothWays(req: () => NextRequest): Promise<{ before: string; after: string }> {
  h.honorOmit = false
  h.row = storedRow()
  const before = await (await GET(req(), params)).text()
  h.honorOmit = true
  h.row = storedRow()
  const after = await (await GET(req(), params)).text()
  return { before, after }
}

beforeEach(() => {
  vi.stubEnv('INTERNAL_API_KEY', MASTER)
  vi.stubEnv('SCANNER_API_KEY', SCANNER)
  vi.stubEnv('ACCESS_ENFORCE', undefined)
  h.honorOmit = true
  h.reads = []
  h.row = storedRow()
  h.resolveOverrides.mockReset()
  h.resolveOverrides.mockResolvedValue(OVERRIDES)
  h.audit.mockReset()
})

afterEach(() => {
  vi.unstubAllEnvs()
})

const CALLERS: [string, () => NextRequest][] = [
  ["the agent's settings fetch (master key, both flags)", () => get('?includeSkillContent=true&includeSkillOverrides=true', MASTER)],
  ['the master key with the overrides flag alone', () => get('?includeSkillOverrides=true', MASTER)],
  ['text-to-cypher (master key, includeSkillContent only)', () => get('?includeSkillContent=true', MASTER)],
  ['the master key, no flag', () => get('', MASTER)],
  ['a scan (scanner key and job credential, both flags)', () => get('?includeSkillContent=true&includeSkillOverrides=true', SCANNER)],
  ["the owner's browser", () => get('')],
]

describe('GET /api/projects/[id] does not read the RoE document', () => {
  test.each(CALLERS)('%s: the whole-row read omits it', async (_who, req) => {
    const res = await GET(req(), params)
    expect(res.status).toBe(200)
    const reads = wholeRowReads()
    expect(reads).toHaveLength(1)
    expect(reads[0].args.omit).toEqual({ roeDocumentData: true })
    expect(await res.json()).not.toHaveProperty('roeDocumentData')
  })

  test.each(CALLERS)('%s: the answer is byte-identical to the one the full read gave', async (_who, req) => {
    const { before, after } = await bothWays(req)
    expect(after).toBe(before)
    expect(before).not.toContain('the document bytes')
  })

  test("the approved skill-text overrides still reach the agent's settings fetch, and only it", async () => {
    const agent = await (await GET(get('?includeSkillContent=true&includeSkillOverrides=true', MASTER), params)).json()
    expect(agent.skillTextOverrides).toEqual(OVERRIDES)
    expect(agent.roeDocumentName).toBe('roe.pdf')
    expect(agent.roeRawText).toBe('the engagement text')
    for (const [query, key] of [['?includeSkillContent=true', MASTER], ['?includeSkillContent=true&includeSkillOverrides=true', SCANNER], ['?includeSkillOverrides=true', undefined]] as const) {
      expect(await (await GET(get(query, key), params)).json()).not.toHaveProperty('skillTextOverrides')
    }
  })
})

describe('PUT /api/projects/[id] does not read the RoE document', () => {
  test('a save without a version: the update returns the row without it', async () => {
    const res = await put({ name: 'renamed' })
    expect(res.status).toBe(200)
    const reads = wholeRowReads()
    expect(reads.map(r => r.op)).toEqual(['update'])
    expect(reads[0].args.omit).toEqual({ roeDocumentData: true })
    const body = await res.json()
    expect(body).not.toHaveProperty('roeDocumentData')
    expect(body).toMatchObject({ name: 'renamed', roeDocumentName: 'roe.pdf' })
  })

  test('a versioned save: the row read after the write omits it', async () => {
    const res = await put({ name: 'renamed', updatedAt: LOADED_AT.toISOString() })
    expect(res.status).toBe(200)
    const reads = wholeRowReads()
    expect(reads.map(r => r.op)).toEqual(['findUnique'])
    expect(reads[0].args.omit).toEqual({ roeDocumentData: true })
    expect(await res.json()).not.toHaveProperty('roeDocumentData')
  })

  test('a save with the tradecraft switches: the row read in the transaction omits it', async () => {
    const res = await put({ name: 'renamed', tradecraftOff: [] })
    expect(res.status).toBe(200)
    const reads = wholeRowReads()
    expect(reads.map(r => r.op)).toEqual(['findUnique'])
    expect(reads[0].args.omit).toEqual({ roeDocumentData: true })
    expect(await res.json()).not.toHaveProperty('roeDocumentData')
  })

  test('the diff and the audit row never need the document, even when a body sends it back', async () => {
    const res = await put({ name: 'renamed', roeDocumentData: 'QUFBQQ==' })
    expect(res.status).toBe(200)
    for (const r of h.reads) {
      expect((r.args.select ?? {}) as Record<string, unknown>).not.toHaveProperty('roeDocumentData')
    }
    expect(h.audit).toHaveBeenCalledTimes(1)
    const entry = h.audit.mock.calls[0][0]
    expect(entry.after.changed).toEqual(['name'])
    expect(entry.before).toEqual({ name: 'P' })
    expect(entry.after.values).toEqual({ name: 'renamed' })
  })
})
