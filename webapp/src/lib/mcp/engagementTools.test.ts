/**
 * The four engagement tools, exercised through their real handlers.
 *
 * What they are for, stated once so the assertions read as consequences rather
 * than as a list: an agent holding an MCP token must be able to take a scope
 * document and stand up a project that PROVABLY cannot violate it. Every test
 * below is one way that could fail quietly.
 *
 * T24 lives here too. Each of these is a new state-changing tool, and a tool
 * that skips a guard the others keep is a hole in a control that holds
 * everywhere else on the surface: the scope check, a rate-limit bucket, the busy
 * check, and an audit row.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'

const h = vi.hoisted(() => ({
  createProject: vi.fn(),
  findProject: vi.fn(),
  updateProject: vi.fn(),
  updateManyProject: vi.fn(),
  createAuthorization: vi.fn(),
  findFirstAuthorization: vi.fn(),
  findUniqueAuthorization: vi.fn(),
  findManyAuthorization: vi.fn(),
  countAuthorization: vi.fn(),
  jevProvider: vi.fn(),
  findFirstScanJob: vi.fn(),
  transaction: vi.fn(),
  busy: vi.fn(),
  audit: vi.fn(),
  fetch: vi.fn(),
  // Hostnames on target IPs: the names the graph holds for preflight's last-run counts.
  graphNames: [] as Record<string, unknown>[],
  graphRuns: [] as Record<string, unknown>[],
}))

vi.mock('@/lib/prisma', () => {
  const client = {
    project: {
      create: (...a: unknown[]) => h.createProject(...a),
      findUnique: (...a: unknown[]) => h.findProject(...a),
      update: (...a: unknown[]) => h.updateProject(...a),
      updateMany: (...a: unknown[]) => h.updateManyProject(...a),
    },
    engagementAuthorization: {
      create: (...a: unknown[]) => h.createAuthorization(...a),
      findFirst: (...a: unknown[]) => h.findFirstAuthorization(...a),
      findUnique: (...a: unknown[]) => h.findUniqueAuthorization(...a),
      findMany: (...a: unknown[]) => h.findManyAuthorization(...a),
      count: (...a: unknown[]) => h.countAuthorization(...a),
    },
    scanJob: { findFirst: (...a: unknown[]) => h.findFirstScanJob(...a) },
    userLlmProvider: { findFirst: (...a: unknown[]) => h.jevProvider(...a) },
    $transaction: (fn: (tx: unknown) => unknown) => h.transaction(fn, client),
  }
  return { default: client }
})
vi.mock('@/lib/graphWriters', () => ({ describeScanWriters: (...a: unknown[]) => h.busy(...a) }))
vi.mock('@/lib/audit', () => ({ writeAudit: (...a: unknown[]) => h.audit(...a) }))
vi.mock('@/app/api/graph/neo4j', () => ({
  getGraphSession: () => ({
    run: async (q: string, p: Record<string, unknown>) => {
      h.graphRuns.push(p)
      const rows = q.includes('UNION ALL')
        ? h.graphNames
        : [{ ipCount: 1, sharedEdge: [], attributionFailed: [], attributed: 1, legacyNames: 0, seenEdges: 1 }]
      return { records: rows.map(r => ({ get: (k: string) => r[k] })) }
    },
    close: async () => {},
  }),
}))

import { McpScopeError, __resetRateLimiter } from '@/lib/mcpAuth'
import {
  attachEngagementAuthorization,
  createProject,
  listEngagementAuthorizations,
  preflightScopeCheck,
} from './engagementTools'
import { updateReconSettings } from './writeTools'
import type { McpContext } from './tools'

const ALL_SCOPES = [
  'recon:read', 'project:create', 'engagement:authorize', 'recon:settings',
] as const

const ctx = (scopes: readonly string[] = ALL_SCOPES): McpContext => ({
  token: {
    tokenId: 't1', userId: 'owner', tokenPrefix: 'rdmn_mcp_aaaaaaaa',
    name: 'agent', scopes: scopes as never,
  },
})

describe('preflight_scope_check: the effective engine of each AI hook', () => {
  const byHook = (r: Awaited<ReturnType<typeof preflightScopeCheck>>) =>
    Object.fromEntries(r.aiHooks.map(x => [x.hook, x]))

  test('reports every hook with its kind and the engine each row asks for', async () => {
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, ffufAiUseJev: false }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.aiHooks.map(x => x.hook)).toEqual([
      'ffuf_extensions', 'nuclei_tags', 'waf_classification', 'takeover_disambiguation',
      'ffuf_base_paths', 'page_type', 'tool_health', 'crawl_seed_order', 'serialized_assess',
      'route_privacy_rank', 'route_exposure_wall', 'route_exposure_assess',
      'injection_field_rank', 'injection_error_read', 'injection_ssrf_rank',
    ])
    expect(byHook(r).ffuf_extensions).toEqual(
      { hook: 'ffuf_extensions', kind: 'engine', engine: 'llm', effective: 'llm' })
  })

  test('a Jev-only hook switched off is off, never "llm"', async () => {
    // It has no LLM engine: false means the step runs with no AI at all.
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    for (const hook of ['ffuf_base_paths', 'page_type', 'tool_health', 'crawl_seed_order',
      'serialized_assess', 'route_privacy_rank', 'route_exposure_wall', 'route_exposure_assess',
      'injection_field_rank', 'injection_error_read', 'injection_ssrf_rank']) {
      expect(byHook(r)[hook]).toEqual({ hook, kind: 'enable', engine: 'off', effective: 'off' })
    }
  })

  const SELECTED = { jevProviderId: 'jev-1' }
  const NOT_SELECTED = "jev → static fallback (no Jev provider selected for the project)"
  const NOT_OWNED = "jev → static fallback (the selected Jev provider is not on the owner's account)"

  test('the serialized-object ranking reports Jev with a selected provider and its fallback without one', async () => {
    h.findProject.mockResolvedValue(projectRow({
      aiInPipeline: true, serializedScanEnabled: true, serializedScanJevRank: true, ...SELECTED }))
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    expect(byHook(await preflightScopeCheck(ctx(), 'p1')).serialized_assess)
      .toEqual({ hook: 'serialized_assess', kind: 'enable', engine: 'jev', effective: 'jev' })
    h.jevProvider.mockResolvedValue(null)
    expect(byHook(await preflightScopeCheck(ctx(), 'p1')).serialized_assess.effective).toBe(NOT_OWNED)
  })

  test('the serialized-object ranking is off while its scan is off, whatever its switch', async () => {
    // The scan defaults off, and with it off recon never reaches the ranking.
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    h.findProject.mockResolvedValue(projectRow({
      aiInPipeline: true, serializedScanEnabled: false, serializedScanJevRank: true, ...SELECTED }))
    expect(byHook(await preflightScopeCheck(ctx(), 'p1')).serialized_assess)
      .toEqual({ hook: 'serialized_assess', kind: 'enable', engine: 'jev',
                 effective: 'off (serializedScanEnabled is false)' })
  })

  test('two of the injection point hooks need a test switch as well as their scan', async () => {
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    const effective = async (over: Record<string, unknown>) => {
      h.findProject.mockResolvedValue(projectRow({
        aiInPipeline: true, injectionPointScanJevRank: true, injectionPointScanJevErrors: true,
        injectionPointScanJevSsrf: true, injectionPointScanEnabled: true,
        injectionPointScanProbeUrlFields: false, injectionPointScanProbeBodyFields: false, ...SELECTED, ...over }))
      const r = byHook(await preflightScopeCheck(ctx(), 'p1'))
      return [r.injection_field_rank, r.injection_error_read, r.injection_ssrf_rank].map(x => x.effective)
    }
    const NO_TEST = 'off (injectionPointScanProbeUrlFields and injectionPointScanProbeBodyFields are false)'
    const NO_SCAN = 'off (injectionPointScanEnabled is false)'
    expect(await effective({})).toEqual([NO_TEST, NO_TEST, 'jev'])
    expect(await effective({ injectionPointScanProbeUrlFields: true })).toEqual(['jev', 'jev', 'jev'])
    expect(await effective({ injectionPointScanProbeBodyFields: true })).toEqual(['jev', 'jev', 'jev'])
    expect(await effective({ injectionPointScanEnabled: false, injectionPointScanProbeUrlFields: true }))
      .toEqual([NO_SCAN, NO_SCAN, NO_SCAN])
  })

  test('a Jev-only hook switched on runs on Jev with a selection, or its fallback without one', async () => {
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, httpxJevPageType: true, ...SELECTED }))
    let r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).page_type).toMatchObject({ kind: 'enable', engine: 'jev', effective: 'jev' })
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, hakrawlerJevSeedOrder: true }))
    r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).crawl_seed_order.effective).toBe(NOT_SELECTED)
  })

  test('a Jev-only hook is off when aiInPipeline is off, whatever its flag says', async () => {
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: false, resourceEnumJevToolHealth: true }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).tool_health).toMatchObject({ engine: 'jev', effective: 'off' })
  })

  test('aiInPipeline off means every hook is off, whatever the engine field says', async () => {
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: false, ffufAiUseJev: true, ...SELECTED }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).ffuf_extensions).toMatchObject({ engine: 'jev', effective: 'off' })
    expect(r.aiHooks.every(x => x.effective === 'off')).toBe(true)
    expect(h.jevProvider).not.toHaveBeenCalled()
  })

  test("a hook on Jev runs on Jev when the project's selection is on the owner's account", async () => {
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, wafAiUseJev: true, ...SELECTED }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).waf_classification).toMatchObject({ engine: 'jev', effective: 'jev' })
    // The exact row the agent resolves: this project's selection, the owner's, either backend.
    expect(h.jevProvider).toHaveBeenCalledWith({
      where: { id: 'jev-1', userId: 'owner', providerType: { in: ['jev', 'jev_openrouter'] } },
      select: { id: true },
    })
  })

  test('a hook on Jev with no provider selected is its static fallback, even with rows on the account', async () => {
    // The agent never falls back to "the owner's first Jev row", so neither does the report.
    h.jevProvider.mockResolvedValue({ id: 'some-row' })
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, nucleiTagsAiUseJev: true }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).nuclei_tags.effective).toBe(NOT_SELECTED)
    expect(byHook(r).ffuf_extensions.effective).toBe('llm')
    expect(h.jevProvider).not.toHaveBeenCalled()
  })

  test("a selection that is not on the owner's account is its static fallback", async () => {
    h.jevProvider.mockResolvedValue(null)
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, ffufAiUseJev: true, ...SELECTED }))
    expect(byHook(await preflightScopeCheck(ctx(), 'p1')).ffuf_extensions.effective).toBe(NOT_OWNED)
  })

  test('a failed lookup is reported as unverified, never as a guess', async () => {
    h.jevProvider.mockRejectedValue(new Error('db down'))
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, takeoverAiUseJev: true, ...SELECTED }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(byHook(r).takeover_disambiguation.effective).toContain('could not check')
  })

  test('all hooks on the LLM never touch the provider table', async () => {
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, ...SELECTED }))
    await preflightScopeCheck(ctx(), 'p1')
    expect(h.jevProvider).not.toHaveBeenCalled()
  })

  test('the response carries counts and engines only: never a token, key or provider row', async () => {
    h.jevProvider.mockResolvedValue({ id: 'jev-1' })
    h.findProject.mockResolvedValue(projectRow({ aiInPipeline: true, ffufAiUseJev: true, ...SELECTED }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(JSON.stringify(r.aiHooks)).not.toMatch(/apikey|api_key|apiKey|token":/i)
  })
})

const AUTH = {
  documentSha256: 'a'.repeat(64),
  documentKind: 'hackerone_program',
  programHandle: 'nba-public',
  issuedAt: '2026-01-01T00:00:00.000Z',
  summary: '428 in-scope, 28 excluded, 3 rps ceiling',
}

const projectRow = (over: Record<string, unknown> = {}) => ({
  id: 'p1',
  userId: 'owner',
  updatedAt: new Date('2026-01-01T00:00:00.000Z'),
  engagementKind: 'internal',
  engagementIdentityHeader: '',
  roeGlobalMaxRps: 0,
  targetDomain: 'example.com',
  targetIps: [],
  ipMode: false,
  domainBatchMode: false,
  domainBatchHosts: [],
  targetGuardrailEnabled: true,
  roeExcludedHosts: [],
  roeForbiddenTools: [],
  roeForbiddenCategories: [],
  roeAllowDos: false,
  roeAllowDataExfiltration: false,
  scanModules: ['domain_discovery', 'port_scan'],
  naabuRateLimit: 1000,
  nucleiRateLimit: 150,
  takeoverRateLimit: 50,
  ffufRate: 0,
  naabuEnabled: true,
  ffufEnabled: true,
  ffufWordlist: '/usr/share/seclists/Discovery/Web-Content/common.txt',
  ...over,
})

beforeEach(() => {
  vi.clearAllMocks()
  __resetRateLimiter()
  h.busy.mockResolvedValue(null)
  h.findProject.mockResolvedValue(projectRow())
  h.createProject.mockResolvedValue({ id: 'p1', name: 'test' })
  h.createAuthorization.mockResolvedValue({ id: 'auth1', recordedAt: new Date() })
  h.findFirstAuthorization.mockResolvedValue(null)
  h.findUniqueAuthorization.mockResolvedValue(null)
  h.findManyAuthorization.mockResolvedValue([])
  h.countAuthorization.mockResolvedValue(0)
  h.jevProvider.mockResolvedValue(null)
  h.findFirstScanJob.mockResolvedValue(null)
  h.updateProject.mockResolvedValue({})
  h.updateManyProject.mockResolvedValue({ count: 1 })
  h.transaction.mockImplementation((fn, client) => fn(client))
  h.audit.mockResolvedValue(undefined)
  // The soft guardrail calls the agent; every test runs against a stub of it.
  h.fetch.mockResolvedValue({ ok: true, json: async () => ({ allowed: true }) })
  vi.stubGlobal('fetch', h.fetch)
})

// --- create_project -----------------------------------------------------------------

describe('create_project fixes scope, and only here', () => {
  test('it needs project:create', async () => {
    await expect(createProject(ctx(['recon:read']), { name: 'x', engagementKind: 'internal', targetDomain: 'a.tld' }))
      .rejects.toBeInstanceOf(McpScopeError)
  })

  test('a single domain creates a project', async () => {
    const r = await createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
    })
    expect(r.created).toBe(true)
    expect(h.createProject.mock.calls[0][0].data.targetDomain).toBe('example.com')
  })

  test('no targeting mode is refused, naming all three', async () => {
    await expect(createProject(ctx(), { name: 'test', engagementKind: 'internal' }))
      .rejects.toThrow(/targetDomain.*targetIps.*domainBatchHosts/s)
  })

  test('two targeting modes are refused rather than resolved', async () => {
    // Picking one for the caller would scan something it did not ask for.
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal',
      targetDomain: 'example.com', targetIps: ['10.0.0.1'],
    })).rejects.toThrow(/mutually exclusive/)
  })

  test('the domain-batch grouping is derived server-side', async () => {
    // The grouping decides the run order, so a client-supplied one is a control
    // the server would be taking from the caller's word.
    await createProject(ctx(), {
      name: 'test', engagementKind: 'internal',
      domainBatchHosts: ['a.example.com', 'b.example.com'],
    })
    const data = h.createProject.mock.calls[0][0].data
    expect(data.domainBatchMode).toBe(true)
    expect(Array.isArray(data.domainBatchGroups)).toBe(true)
    expect(data.domainBatchGroups).not.toHaveLength(0)
  })

  test('the owner is the TOKEN owner, never a body-supplied one', async () => {
    await createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { userId: 'someone-else' } as never,
    }).catch(() => {})
    if (h.createProject.mock.calls.length > 0) {
      expect(h.createProject.mock.calls[0][0].data.userId).toBe('owner')
    }
  })
})

describe('B-3: create_project runs the hard guardrail the form runs', () => {
  // Scan start refuses these anyway, but a project nobody may ever scan should
  // not be created either, least of all with an authorization record attached.
  test('a permanently blocked single domain is refused and nothing is written', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'portal.example.gov',
    })).rejects.toThrow(/permanently blocked: portal\.example\.gov/)
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('a wildcard is stripped before the check, not used to slip past it', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: '*.example.gov',
    })).rejects.toThrow(/permanently blocked/)
  })

  test('one blocked host refuses the whole batch, and the refusal names that host', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal',
      domainBatchHosts: ['a.example.com', 'portal.example.gov'],
    })).rejects.toThrow(/permanently blocked: portal\.example\.gov:/)
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test.each(['www.agency.gov.uk', 'www.isa.org.jm', 'x.met.police.uk'])(
    'a batch host %s under a government name is refused although its root is not blocked',
    async (host) => {
      await expect(createProject(ctx(), {
        name: 'test', engagementKind: 'internal', domainBatchHosts: ['a.example.com', host],
      })).rejects.toThrow(new RegExp(`permanently blocked: ${host.replace(/\./g, '\\.')}:`))
      expect(h.createProject).not.toHaveBeenCalled()
    },
  )

  test('a single-domain prefix that makes a blocked host is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'org.jm', subdomainList: ['isa.'],
    })).rejects.toThrow(/permanently blocked: isa\.org\.jm:/)
    expect(h.createProject).not.toHaveBeenCalled()
  })
})

describe('create_project enforces the third-party rule before writing anything', () => {
  test('third_party with no ceiling is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      authorization: AUTH,
    })).rejects.toThrow(/rate ceiling/)
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('third_party with a 0 ceiling is refused, saying what 0 means', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 0 },
      authorization: AUTH,
    })).rejects.toThrow(/NO ceiling/)
  })

  test('third_party with no authorization is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
    })).rejects.toThrow(/authorized it/)
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('third_party with both is created, and the authorization with it', async () => {
    const r = await createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: AUTH,
    })
    expect(r.created).toBe(true)
    expect(h.createAuthorization).toHaveBeenCalled()
    expect(h.createAuthorization.mock.calls[0][0].data.documentSha256).toBe(AUTH.documentSha256)
  })

  test('the project and its authorization are written in ONE transaction', async () => {
    // A project that exists without the record that authorized it is exactly
    // the state the third-party rule is meant to make impossible.
    await createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: AUTH,
    })
    expect(h.transaction).toHaveBeenCalledTimes(1)
  })
})

describe('create_project takes a digest, never the document', () => {
  test('documentText is digested here and not stored', async () => {
    await createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: { ...AUTH, documentSha256: undefined, documentText: 'in scope: *.example.com' },
    })
    const data = h.createAuthorization.mock.calls[0][0].data
    expect(data.documentSha256).toMatch(/^[0-9a-f]{64}$/)
    expect(JSON.stringify(data)).not.toContain('in scope')
  })

  test('a malformed digest is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: { ...AUTH, documentSha256: 'not-a-digest' },
    })).rejects.toThrow(/64 lower-case hex/)
  })

  test('a future issuedAt is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: { ...AUTH, issuedAt: new Date(Date.now() + 86_400_000).toISOString() },
    })).rejects.toThrow(/future/)
  })

  test('recordedAt is the server clock, never the caller s', async () => {
    // A timestamp a caller can choose proves nothing.
    await createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: { ...AUTH, recordedAt: '1999-01-01T00:00:00.000Z' } as never,
    })
    expect(h.createAuthorization.mock.calls[0][0].data).not.toHaveProperty('recordedAt')
  })

  test('the writing token is recorded, so a revoked one stays attributable', async () => {
    await createProject(ctx(), {
      name: 'test', engagementKind: 'third_party', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3 },
      authorization: AUTH,
    })
    expect(h.createAuthorization.mock.calls[0][0].data.recordedByTokenId).toBe('t1')
  })
})

describe('create_project is safe to retry', () => {
  test('the same idempotency key returns the FIRST project', async () => {
    // A retry is the normal failure path for an unattended loop, and a retry
    // that creates a second project is two engagements where the operator
    // authorized one.
    h.findUniqueAuthorization.mockResolvedValue({
      projectId: 'p1', project: { userId: 'owner', name: 'first' },
    })
    const r = await createProject(ctx(), {
      name: 'second', engagementKind: 'internal', targetDomain: 'example.com',
      idempotencyKey: 'nba-public-abc12345',
    })
    expect(r.created).toBe(false)
    expect(r.projectId).toBe('p1')
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('another account s idempotency key is refused, not returned', async () => {
    h.findUniqueAuthorization.mockResolvedValue({
      projectId: 'p1', project: { userId: 'someone-else', name: 'theirs' },
    })
    await expect(createProject(ctx(), {
      name: 'x', engagementKind: 'internal', targetDomain: 'example.com',
      idempotencyKey: 'nba-public-abc12345',
    })).rejects.toThrow(/another account/)
  })

  test('the key is checked BEFORE anything is written', async () => {
    h.findUniqueAuthorization.mockResolvedValue({
      projectId: 'p1', project: { userId: 'owner', name: 'first' },
    })
    await createProject(ctx(), {
      name: 'x', engagementKind: 'internal', targetDomain: 'example.com',
      idempotencyKey: 'k'.repeat(12),
    })
    expect(h.transaction).not.toHaveBeenCalled()
  })
})

describe('create_project validates what it writes', () => {
  test('the engagement limits go in `settings`, like any other field', async () => {
    // There is no `roe` argument any more. A limit is an ordinary setting, so a
    // caller does not have to know which block a field belongs to before it can
    // open an engagement.
    await createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { roeGlobalMaxRps: 3, roeExcludedHosts: ['pay.example.com'] },
    })
    const data = h.createProject.mock.calls[0][0].data
    expect(data.roeGlobalMaxRps).toBe(3)
    expect(data.roeExcludedHosts).toEqual(['pay.example.com'])
  })

  test('an engagement RECORD field is refused by name, even at creation', async () => {
    // The contract is a person's to write. It carries third-party personal data
    // and nothing in the pipeline enforces it.
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { roeClientContactEmail: 'someone@client.test' },
    })).rejects.toThrow(/roeClientContactEmail/)
  })

  test('the derived engagement flag is refused at creation too', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { roeEnabled: true },
    })).rejects.toThrow(/roeEnabled/)
  })

  test('an out-of-bounds tuning value is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { naabuThreads: 999_999 },
    })).rejects.toThrow(/between/)
  })

  test('an identity header that would re-point the request is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      engagementIdentityHeader: 'Host: victim.com',
    })).rejects.toThrow(/host/)
  })

  test('an ordinary identity header is accepted', async () => {
    await createProject(ctx(), {
      name: 'test', engagementKind: 'internal', targetDomain: 'example.com',
      engagementIdentityHeader: 'X-Bug-Bounty: my-handle',
    })
    expect(h.createProject.mock.calls[0][0].data.engagementIdentityHeader)
      .toBe('X-Bug-Bounty: my-handle')
  })
})

// --- the engagement limits, through the ordinary settings path -------------------------

describe('an engagement limit is changed with update_recon_settings', () => {
  test('lowering the ceiling is accepted', async () => {
    h.findProject.mockResolvedValue(projectRow({ roeGlobalMaxRps: 3 }))
    await updateReconSettings(ctx(['recon:settings']), 'p1', { roeGlobalMaxRps: 1 })
    expect(h.updateManyProject).toHaveBeenCalled()
    expect(h.updateManyProject.mock.calls[0][0].data).toEqual({ roeGlobalMaxRps: 1 })
  })

  test('raising the ceiling is ALSO accepted, and audited', async () => {
    // The direction rule is gone. What replaced it is not permissiveness: the
    // ceiling is applied at scan start whatever it says, so raising it changes
    // what runs rather than what is checked, and preflight_scope_check reports
    // the resolved rates. The audit row is what records the move.
    h.findProject.mockResolvedValue(projectRow({ roeGlobalMaxRps: 3 }))
    await updateReconSettings(ctx(['recon:settings']), 'p1', { roeGlobalMaxRps: 10 })
    expect(h.updateManyProject.mock.calls[0][0].data).toEqual({ roeGlobalMaxRps: 10 })
    const row = h.audit.mock.calls[0][0]
    expect(row.before).toEqual({ roeGlobalMaxRps: 3 })
  })

  test('recon:settings is enough; project:create is not required', async () => {
    // B4: project:create governs create_project alone now.
    h.findProject.mockResolvedValue(projectRow({ roeGlobalMaxRps: 3 }))
    await expect(
      updateReconSettings(ctx(['recon:settings']), 'p1', { roeExcludedHosts: ['a.tld'] })
    ).resolves.toBeTruthy()
  })

  test('an engagement RECORD field is still refused by name', async () => {
    h.findProject.mockResolvedValue(projectRow({}))
    await expect(
      updateReconSettings(ctx(['recon:settings']), 'p1', { roeClientName: 'Acme' })
    ).rejects.toThrow(/roeClientName/)
  })

  test('it is refused while a scan is writing the graph', async () => {
    // The running scan read its settings at start, so a change accepted
    // mid-scan is one that silently did not apply.
    h.busy.mockResolvedValue('a full recon is running')
    await expect(
      updateReconSettings(ctx(['recon:settings']), 'p1', { roeGlobalMaxRps: 1 })
    ).rejects.toThrow(/will not see/)
  })
})

// --- attach_engagement_authorization -------------------------------------------------------

describe('attach_engagement_authorization is append-only', () => {
  test('it needs engagement:authorize, which project:create does not imply', async () => {
    await expect(attachEngagementAuthorization(ctx(['project:create']), 'p1', AUTH))
      .rejects.toBeInstanceOf(McpScopeError)
  })

  test('it creates rather than updating', async () => {
    await attachEngagementAuthorization(ctx(), 'p1', AUTH)
    expect(h.createAuthorization).toHaveBeenCalled()
  })

  test('it reports what it supersedes without removing it', async () => {
    h.findFirstAuthorization.mockResolvedValue({ id: 'auth0', programHandle: 'nba-public' })
    const r = await attachEngagementAuthorization(ctx(), 'p1', AUTH)
    expect(r.supersedes).toBe('auth0')
    expect(r.note).toMatch(/Append-only/)
  })

  test('a DIFFERENT program is flagged, and does not re-point the project', async () => {
    // A project quietly re-authorized against another program's scope is the
    // failure this note exists for.
    h.findFirstAuthorization.mockResolvedValue({ id: 'auth0', programHandle: 'other-program' })
    const r = await attachEngagementAuthorization(ctx(), 'p1', AUTH)
    expect(r.note).toMatch(/DIFFERENT program/)
    expect(r.note).toMatch(/still the one it was created with/)
  })

  test('it writes an audit row carrying the digest', async () => {
    await attachEngagementAuthorization(ctx(), 'p1', AUTH)
    const row = h.audit.mock.calls[0][0]
    expect(row.action).toBe('mcp.attach_authorization')
    expect((row.after as Record<string, unknown>).documentSha256).toBe(AUTH.documentSha256)
  })

  test('there is no update or delete path on this module', async () => {
    const mod = await import('./engagementTools')
    const names = Object.keys(mod).join(' ')
    expect(names).not.toMatch(/updateAuthorization|deleteAuthorization|revokeAuthorization/)
  })
})

// --- preflight_scope_check -------------------------------------------------------------

describe('preflight_scope_check reports RESOLVED values', () => {
  test('it needs only recon:read', async () => {
    await expect(preflightScopeCheck(ctx([]), 'p1')).rejects.toBeInstanceOf(McpScopeError)
    await expect(preflightScopeCheck(ctx(['recon:read']), 'p1')).resolves.toBeTruthy()
  })

  test('a rate above the ceiling is reported at the ceiling, not as written', async () => {
    h.findProject.mockResolvedValue(projectRow({
      roeEnabled: true, roeGlobalMaxRps: 3, naabuRateLimit: 1000,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    const naabu = r.resolvedRates.find(x => x.field === 'naabuRateLimit')!
    expect(naabu.written).toBe(1000)
    expect(naabu.resolved).toBe(3)
    expect(naabu.capped).toBe(true)
  })

  test('a zero that means unlimited is reported at the ceiling too', async () => {
    // The failure a `value > ceiling` check cannot see.
    h.findProject.mockResolvedValue(projectRow({
      roeEnabled: true, roeGlobalMaxRps: 3, ffufRate: 0,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    const ffuf = r.resolvedRates.find(x => x.field === 'ffufRate')!
    expect(ffuf.resolved).toBe(3)
    expect(ffuf.wasUnlimited).toBe(true)
  })

  test('with no ceiling, a zero rate is reported as unlimited rather than as zero', async () => {
    const r = await preflightScopeCheck(ctx(), 'p1')
    const ffuf = r.resolvedRates.find(x => x.field === 'ffufRate')!
    expect(ffuf.resolved).toBe(0)
    expect(ffuf.wasUnlimited).toBe(true)
  })

  test.each([0, -1])(
    'a rate written as %s is reported at the ceiling whatever its zero_means, as the scan runs it',
    async written => {
      // R-7: apply_roe_rate_cap raises every capped value at or below 0. A
      // stored nucleiRateLimit of 0 (min 1, no zero_means) was reported as 0
      // while the scan ran it at the ceiling.
      h.findProject.mockResolvedValue(projectRow({
        roeEnabled: true, roeGlobalMaxRps: 3, nucleiRateLimit: written,
      }))
      const r = await preflightScopeCheck(ctx(), 'p1')
      const nuclei = r.resolvedRates.find(x => x.field === 'nucleiRateLimit')!
      expect(nuclei).toMatchObject({ written, resolved: 3, capped: true, wasUnlimited: false })
    },
  )

  test('with no ceiling, a zero rate without zero_means is reported as written', async () => {
    h.findProject.mockResolvedValue(projectRow({ nucleiRateLimit: 0 }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    const nuclei = r.resolvedRates.find(x => x.field === 'nucleiRateLimit')!
    expect(nuclei).toMatchObject({ written: 0, resolved: 0, capped: false, wasUnlimited: false })
  })

  test('no rate ever resolves above the ceiling', async () => {
    h.findProject.mockResolvedValue(projectRow({
      roeEnabled: true, roeGlobalMaxRps: 3,
      naabuRateLimit: 5000, nucleiRateLimit: 500, takeoverRateLimit: 500,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.ratesExceedingCeiling).toEqual([])
    for (const rate of r.resolvedRates) {
      expect(rate.resolved, rate.field).toBeLessThanOrEqual(3)
      expect(rate.resolved, `${rate.field}: a 0 is no limit at all`).toBeGreaterThan(0)
    }
  })

  test('an escaping wordlist path is reported as dropped', async () => {
    h.findProject.mockResolvedValue(projectRow({ ffufWordlist: '/etc/shadow' }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.rewrittenAtScanStart.some(x => x.field === 'ffufWordlist')).toBe(true)
  })

  test('what stealth mode forces is reported, and nothing it would leave alone', async () => {
    const loud = { injectionPointScanEnabled: true, injectionPointScanProbeUrlFields: true, injectionPointScanProbeBodyFields: false,
      crtshMaxResults: 5000, subfinderMaxResults: 50 }
    h.findProject.mockResolvedValue(projectRow({ ...loud, stealthMode: true }))
    const on = (await preflightScopeCheck(ctx(), 'p1')).rewrittenAtScanStart
    expect(on).toEqual(expect.arrayContaining([
      { field: 'injectionPointScanProbeUrlFields', written: true, willRun: false, why: 'forced by stealth mode' },
      { field: 'crtshMaxResults', written: 5000, willRun: 100, why: 'forced by stealth mode' },
    ]))
    const names = on.map(x => x.field)
    expect(names).not.toContain('injectionPointScanEnabled')
    expect(names).not.toContain('injectionPointScanProbeBodyFields')
    expect(names).not.toContain('subfinderMaxResults')
    h.findProject.mockResolvedValue(projectRow({ ...loud, stealthMode: false }))
    expect((await preflightScopeCheck(ctx(), 'p1')).rewrittenAtScanStart.map(x => x.why)).not.toContain('forced by stealth mode')
  })

  test('a rate stealth mode sets still comes down to the engagement ceiling', async () => {
    h.findProject.mockResolvedValue(projectRow({ stealthMode: true, roeGlobalMaxRps: 1 }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    const rates = new Set(r.resolvedRates.map(x => x.field))
    for (const x of r.rewrittenAtScanStart.filter(o => rates.has(o.field))) expect(Number(x.willRun), x.field).toBeLessThanOrEqual(1)
  })

  test('a tool enabled in a phase that is not running is named as a silent no-op', async () => {
    // The two-level model biting: the scan succeeds, that tool never runs, and
    // no result field says why.
    h.findProject.mockResolvedValue(projectRow({
      scanModules: ['domain_discovery'], ffufEnabled: true,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.silentNoOps.some(x => x.field === 'ffufEnabled')).toBe(true)
  })

  // Plan 06.7: js_recon is not a scanModules phase. JS recon runs on
  // jsReconEnabled alone and reads what resource_enum and http_probe found;
  // jsluice runs inside resource_enum.
  test('JS recon without a js_recon scan module is not a no-op when it has crawler input', async () => {
    h.findProject.mockResolvedValue(projectRow({
      scanModules: ['domain_discovery', 'http_probe', 'resource_enum'], jsReconEnabled: true,
      jsReconAiSdkDetectionEnabled: true, jsluiceEnabled: true,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    for (const field of ['jsReconEnabled', 'jsReconAiSdkDetectionEnabled', 'jsluiceEnabled']) {
      expect(r.silentNoOps.some(x => x.field === field), field).toBe(false)
    }
  })

  test('JS recon with neither resource_enum nor http_probe is named as having no input', async () => {
    h.findProject.mockResolvedValue(projectRow({ scanModules: ['domain_discovery'], jsReconEnabled: true }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    const hit = r.silentNoOps.find(x => x.field === 'jsReconEnabled')
    expect(hit?.why).toMatch(/resource_enum.*http_probe/)
    expect(hit?.why).not.toMatch(/'js_recon' is not in scanModules/)
  })

  test('a JS recon option is a no-op while JS recon itself is off, whatever scanModules says', async () => {
    h.findProject.mockResolvedValue(projectRow({
      scanModules: ['domain_discovery', 'http_probe', 'resource_enum', 'js_recon'],
      jsReconEnabled: false, jsReconAiSdkDetectionEnabled: true,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.silentNoOps.find(x => x.field === 'jsReconAiSdkDetectionEnabled')?.why).toMatch(/jsReconEnabled/)
  })

  test('jsluice is a no-op exactly when resource_enum does not run', async () => {
    h.findProject.mockResolvedValue(projectRow({ scanModules: ['domain_discovery', 'http_probe'], jsluiceEnabled: true }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.silentNoOps.find(x => x.field === 'jsluiceEnabled')?.why).toMatch(/resource_enum/)
  })

  test('a tool enabled in a phase that IS running is not a no-op', async () => {
    h.findProject.mockResolvedValue(projectRow({
      scanModules: ['domain_discovery', 'port_scan'], naabuEnabled: true,
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.silentNoOps.some(x => x.field === 'naabuEnabled')).toBe(false)
  })

  test('startable is false exactly when start_recon would refuse', async () => {
    h.findProject.mockResolvedValue(projectRow({
      engagementKind: 'third_party', roeEnabled: true, roeGlobalMaxRps: 3,
    }))
    h.countAuthorization.mockResolvedValue(0)
    expect((await preflightScopeCheck(ctx(), 'p1')).startable).toBe(false)

    h.countAuthorization.mockResolvedValue(1)
    expect((await preflightScopeCheck(ctx(), 'p1')).startable).toBe(true)
  })

  test('it returns no credential and no client identity', async () => {
    h.findProject.mockResolvedValue(projectRow({
      cypherfixGithubToken: 'ghp_secret',
      roeClientContactEmail: 'someone@client.example',
      graphqlAuthValue: 'Bearer secret',
    }))
    const serialised = JSON.stringify(await preflightScopeCheck(ctx(), 'p1'))
    expect(serialised).not.toContain('ghp_secret')
    expect(serialised).not.toContain('client.example')
    expect(serialised).not.toContain('Bearer secret')
  })

  test('it reports the provenance of the last run', async () => {
    // The middle of the chain an incident review walks: a graph node, the scan
    // job that wrote it, the settings it ran with, the document that permitted
    // looking. JobQueue.settingsHash is the only other settings fingerprint and
    // it is deleted with the queue row at dispatch.
    h.findFirstScanJob.mockResolvedValue({
      id: 'job1', kind: 'full_recon', status: 'completed',
      startedAt: new Date('2026-01-01T00:00:00.000Z'), versionId: 'v3',
      settingsHash: 'f'.repeat(64), authorizationId: 'auth1',
    })
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.lastRun?.scanJobId).toBe('job1')
    expect(r.lastRun?.authorizationId).toBe('auth1')
    expect(r.lastRun?.scanVersionId).toBe('v3')
  })

  test('it says when the settings changed since the last run', async () => {
    // The graph you are looking at was produced by a DIFFERENT configuration
    // than the one being reported.
    h.findFirstScanJob.mockResolvedValue({
      id: 'job1', kind: 'full_recon', status: 'completed', startedAt: new Date(),
      versionId: null, settingsHash: 'f'.repeat(64), authorizationId: null,
    })
    expect((await preflightScopeCheck(ctx(), 'p1')).lastRun?.settingsChangedSince).toBe(true)
  })

  test('a run that predates provenance reports null, not false', async () => {
    // "We do not know" is not "nothing changed".
    h.findFirstScanJob.mockResolvedValue({
      id: 'job0', kind: 'full_recon', status: 'completed', startedAt: new Date(),
      versionId: null, settingsHash: null, authorizationId: null,
    })
    expect((await preflightScopeCheck(ctx(), 'p1')).lastRun?.settingsChangedSince).toBeNull()
  })

  test('a project that has never been scanned reports no last run', async () => {
    expect((await preflightScopeCheck(ctx(), 'p1')).lastRun).toBeNull()
  })

  test('it says whether the RoE document the last run ran under was replaced since', async () => {
    const { digestScopeDocument } = await import('@/lib/engagement')
    h.findProject.mockResolvedValue(projectRow({ roeRawText: 'RoE B' }))
    h.findFirstScanJob.mockResolvedValue({
      id: 'job1', kind: 'full_recon', status: 'completed', startedAt: new Date(),
      versionId: null, settingsHash: null, authorizationId: null, roeTextSha256: digestScopeDocument('RoE A'),
    })
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.lastRun?.roeChangedSince).toBe(true)
    h.findFirstScanJob.mockResolvedValue({
      id: 'job1', kind: 'full_recon', status: 'completed', startedAt: new Date(),
      versionId: null, settingsHash: null, authorizationId: null, roeTextSha256: digestScopeDocument('RoE B'),
    })
    expect((await preflightScopeCheck(ctx(), 'p1')).lastRun?.roeChangedSince).toBe(false)
  })

  test('limits a RoE document applied are not reported as legacy drift', async () => {
    // roeEnabled is a column nothing writes; a replace that sets a ceiling
    // leaves it false, and every replaced project used to read as drifted.
    h.findProject.mockResolvedValue(projectRow({
      roeGlobalMaxRps: 5, roeEnabled: false, roeParsedJson: { version: 2, applied: { roeGlobalMaxRps: 5 } },
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.engagementLimits.limitsNewlyDerived).toBe(false)
    expect(JSON.stringify(r)).not.toContain('"applied"')

    h.findProject.mockResolvedValue(projectRow({ roeGlobalMaxRps: 5, roeEnabled: false }))
    expect((await preflightScopeCheck(ctx(), 'p1')).engagementLimits.limitsNewlyDerived).toBe(true)
  })

  test('a missing project is refused, not reported as an empty one', async () => {
    // assertMcpProjectAccess gets there first and refuses with the same message
    // it uses for another account's project. That is deliberate: distinguishing
    // "does not exist" from "not yours" is a project enumeration oracle.
    h.findProject.mockResolvedValue(null)
    await expect(preflightScopeCheck(ctx(), 'p1')).rejects.toThrow(/not found/)
  })
})

describe('list_engagement_authorizations', () => {
  test('it returns the history newest first and says it is append-only', async () => {
    h.findManyAuthorization.mockResolvedValue([{ id: 'auth2' }, { id: 'auth1' }])
    const r = await listEngagementAuthorizations(ctx(), 'p1')
    expect(r.authorizations).toHaveLength(2)
    expect(h.findManyAuthorization.mock.calls[0][0].orderBy).toEqual({ recordedAt: 'desc' })
    expect(r.note).toMatch(/Append-only/)
  })

  test('an empty list is a real answer for an internal engagement', async () => {
    const r = await listEngagementAuthorizations(ctx(), 'p1')
    expect(r.authorizations).toEqual([])
  })
})

// --- T24: the guards every state-changing tool keeps ----------------------------------------

describe('T24 every new tool joins the guards the others keep', () => {
  test('each state-changing tool writes an audit row', async () => {
    await createProject(ctx(), { name: 'a', engagementKind: 'internal', targetDomain: 'a.tld' })
    expect(h.audit).toHaveBeenCalledTimes(1)

    h.audit.mockClear()
    h.findProject.mockResolvedValue(projectRow())
    await updateReconSettings(ctx(), 'p1', { roeExcludedHosts: ['a.tld'] })
    expect(h.audit).toHaveBeenCalledTimes(1)

    h.audit.mockClear()
    await attachEngagementAuthorization(ctx(), 'p1', AUTH)
    expect(h.audit).toHaveBeenCalledTimes(1)
  })

  test('each read-only tool writes none', async () => {
    await preflightScopeCheck(ctx(), 'p1')
    await listEngagementAuthorizations(ctx(), 'p1')
    expect(h.audit).not.toHaveBeenCalled()
  })

  test('every tool taking a projectId asserts access to it', async () => {
    // assertMcpProjectAccess loads the project and compares its owner. A tool
    // that skipped it would read another account's engagement.
    h.findProject.mockResolvedValue({ ...projectRow(), userId: 'someone-else' })
    for (const call of [
      () => updateReconSettings(ctx(), 'p1', { roeExcludedHosts: ['a'] }),
      () => attachEngagementAuthorization(ctx(), 'p1', AUTH),
      () => preflightScopeCheck(ctx(), 'p1'),
      () => listEngagementAuthorizations(ctx(), 'p1'),
    ]) {
      await expect(call()).rejects.toThrow()
    }
  })
})

describe('create_project judges a single-domain target as the form does', () => {
  const create = (over: Record<string, unknown>) =>
    createProject(ctx(), { name: 'test', engagementKind: 'internal', ...over } as never)

  test('a public suffix is refused with its reason, and nothing is written', async () => {
    await expect(create({ targetDomain: 'co.uk' })).rejects.toThrow(/co\.uk \(a public suffix/)
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('an address in the domain field is refused: use targetIps', async () => {
    await expect(create({ targetDomain: '192.0.2.10' })).rejects.toThrow(/use IP mode/)
  })

  test('the target is stored normalised: lower case, wildcard marker stripped', async () => {
    await create({ targetDomain: '*.API.Example.COM' })
    expect(h.createProject.mock.calls[0][0].data.targetDomain).toBe('api.example.com')
  })

  test('prefixes may have several labels and are stored in the form the project form writes', async () => {
    await create({ targetDomain: 'example.com', subdomainList: ['www', 'eu.api.', '.'] })
    expect(h.createProject.mock.calls[0][0].data.subdomainList).toEqual(['www.', 'eu.api.', '.'])
  })

  test('a prefix that is not one is refused', async () => {
    await expect(create({ targetDomain: 'example.com', subdomainList: ['*'] })).rejects.toThrow(/not a valid subdomain prefix/)
  })

  test('subdomainList outside single-domain mode is refused, not silently stored', async () => {
    await expect(create({ domainBatchHosts: ['www.example.com'], subdomainList: ['www'] }))
      .rejects.toThrow(/single-domain project/)
    expect(h.createProject).not.toHaveBeenCalled()
  })
})

describe('Q-1: create_project runs the soft guardrail the HTTP create runs', () => {
  test('a refusal blocks the create and nothing is written', async () => {
    h.fetch.mockResolvedValue({ ok: true, json: async () => ({ allowed: false, reason: 'not an owned asset' }) })
    await expect(createProject(ctx(), { name: 'x', engagementKind: 'internal', targetDomain: 'example.com' }))
      .rejects.toMatchObject({ code: 'target_blocked' })
    expect(h.createProject).not.toHaveBeenCalled()
    expect(JSON.parse(h.fetch.mock.calls[0][1].body).target_domain).toBe('example.com')
  })

  test('a batch sends its orgs and scan roots as a list', async () => {
    await createProject(ctx(), { name: 'x', engagementKind: 'internal', domainBatchHosts: ['www.acme.co.uk', '*.example.org'] })
    expect(JSON.parse(h.fetch.mock.calls[0][1].body).target_domains).toEqual(['acme.co.uk', 'example.org'])
  })

  test('settings.targetGuardrailEnabled false switches it off, as on the HTTP route', async () => {
    await createProject(ctx(), {
      name: 'x', engagementKind: 'internal', targetDomain: 'example.com',
      settings: { targetGuardrailEnabled: false },
    })
    expect(h.fetch).not.toHaveBeenCalled()
    expect(h.createProject).toHaveBeenCalled()
  })

  test('an unreachable agent fails open', async () => {
    h.fetch.mockRejectedValue(new Error('ECONNREFUSED'))
    await createProject(ctx(), { name: 'x', engagementKind: 'internal', targetDomain: 'example.com' })
    expect(h.createProject).toHaveBeenCalled()
  })
})

describe('MCP-06: preflight_scope_check reports the derived scope', () => {
  test('the group shape keeps its old keys and adds the current ones', async () => {
    h.findProject.mockResolvedValue(projectRow({
      targetDomain: '', domainBatchMode: true,
      domainBatchHosts: ['*.example.com', 'example.com', 'www.acme.co.uk'],
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.domainBatchGroupShape).toEqual([
      { rootDomain: 'example.com', wildcard: true, includesRoot: true, hostCount: 0,
        scanRoot: 'example.com', orgDomain: 'example.com', mode: 'enumerate', includeRoot: true },
      { rootDomain: 'acme.co.uk', wildcard: false, includesRoot: false, hostCount: 1,
        scanRoot: 'acme.co.uk', orgDomain: 'acme.co.uk', mode: 'exact', includeRoot: false },
    ])
    expect(r.scope.scopeGroups).toHaveLength(2)
    expect(r.scope.guardrailNames).toContain('www.acme.co.uk')
    expect(r.scope.invalidEntries).toEqual([])
  })

  test('a stored entry the current rules refuse is listed, and the scan is not startable', async () => {
    h.findProject.mockResolvedValue(projectRow({
      targetDomain: '', domainBatchMode: true, domainBatchHosts: ['*.github.io', 'www.example.com'],
    }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.invalidEntries).toEqual([{ entry: '*.github.io', reason: 'wildcard_on_suffix' }])
    expect(r.startable).toBe(false)
  })

  test('a single-domain project is one group', async () => {
    h.findProject.mockResolvedValue(projectRow({ targetDomain: 'example.com', subdomainList: ['www.'] }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.scopeGroups.map(g => [g.scanRoot, g.mode, g.exactHosts])).toEqual([['example.com', 'exact', ['www.example.com']]])
    expect(r.scope.domainBatchGroupShape).toEqual([])
  })
})

// --- Hostnames on target IPs (design §9, 04_ui_spec §6) --------------------------------

const IP_ARGS = { name: 'ip', engagementKind: 'internal' as const, targetIps: ['203.0.113.0/30'] }

describe('create_project and the hostname policy of an IP project', () => {
  test('a new IP project writes no mode, so the column default ip_only applies (D-02)', async () => {
    await createProject(ctx(), IP_ARGS)
    const data = h.createProject.mock.calls[0][0].data
    expect(data.ipMode).toBe(true)
    expect(data).not.toHaveProperty('ipHostnameMode')
  })

  test('the policy is set through settings and stored canonical', async () => {
    await createProject(ctx(), { ...IP_ARGS, settings: {
      ipHostnameMode: 'record_filter', ipHostnameInclude: ['*Example.com'], ipHostnameMaxScanned: 20,
    } })
    expect(h.createProject.mock.calls[0][0].data).toMatchObject({
      ipHostnameMode: 'record_filter', ipHostnameInclude: ['*.example.com'], ipHostnameMaxScanned: 20,
    })
  })

  test('scan_all without its confirmation is refused, and nothing is written', async () => {
    await expect(createProject(ctx(), { ...IP_ARGS, settings: { ipHostnameMode: 'scan_all' } }))
      .rejects.toMatchObject({ code: 'setting_rejected', message: expect.stringMatching(/ipHostnameScanAllConfirmed/) })
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('scan_all with its confirmation is created', async () => {
    await createProject(ctx(), { ...IP_ARGS, settings: { ipHostnameMode: 'scan_all', ipHostnameScanAllConfirmed: true } })
    expect(h.createProject.mock.calls[0][0].data.ipHostnameScanAllConfirmed).toBe(true)
  })

  test('scan_all is refused on a third-party engagement, whatever the confirmation (D-03)', async () => {
    await expect(createProject(ctx(), {
      ...IP_ARGS, engagementKind: 'third_party', authorization: AUTH,
      settings: { roeGlobalMaxRps: 3, ipHostnameMode: 'scan_all', ipHostnameScanAllConfirmed: true },
    } as never)).rejects.toMatchObject({ code: 'setting_rejected', message: expect.stringMatching(/third_party/) })
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('record_filter without an include entry is refused', async () => {
    await expect(createProject(ctx(), { ...IP_ARGS, settings: { ipHostnameMode: 'record_filter' } }))
      .rejects.toThrow(/ipHostnameInclude/)
  })

  test('a hard-blocked include entry is refused as target_blocked', async () => {
    await expect(createProject(ctx(), { ...IP_ARGS, settings: {
      ipHostnameMode: 'record_filter', ipHostnameInclude: ['*.example.com', '*.agency.gov.uk'],
    } })).rejects.toMatchObject({ code: 'target_blocked' })
    expect(h.createProject).not.toHaveBeenCalled()
  })

  test('an unknown mode is refused by the registry vocabulary', async () => {
    await expect(createProject(ctx(), { ...IP_ARGS, settings: { ipHostnameMode: 'scan_more' } }))
      .rejects.toMatchObject({ code: 'setting_rejected' })
  })

  test('a domain project carrying a hostname policy is refused', async () => {
    await expect(createProject(ctx(), {
      name: 'd', engagementKind: 'internal', targetDomain: 'example.com', settings: { ipHostnameMode: 'record_only' },
    })).rejects.toThrow(/only to IP-mode projects/)
  })
})

describe('preflight_scope_check shows an IP project\'s hostname policy', () => {
  const ipRow = (over: Record<string, unknown> = {}) => projectRow({
    targetDomain: '', ipMode: true, targetIps: ['203.0.113.0/30'],
    ipHostnameMode: 'record_filter', ipHostnameInclude: ['*.example.com'], ipHostnameExclude: ['old.example.com'],
    ipHostnamePassiveExpand: true, ipHostnameScanAllConfirmed: false,
    ipHostnameMaxScanned: 100, ipHostnamePassiveMaxNames: 500,
    tlsxRevPtrSni: false, shodanReverseDns: true, vhostSniUseGraphCandidates: true,
    ...over,
  })

  test('the policy, with the last-run counts null until a run records hostnames', async () => {
    h.findProject.mockResolvedValue(ipRow())
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.hostnamePolicy).toEqual({
      ipHostnameMode: 'record_filter', include: ['*.example.com'], exclude: ['old.example.com'],
      passiveExpand: true, scanAllConfirmed: false, maxScanned: 100, passiveMaxNames: 500,
      recordedLastRun: null, wouldScanLastRun: null, problem: null,
    })
    expect(r.startable).toBe(true)
    expect(r.notes.join(' ')).toMatch(/scope\.hostnamePolicy/)
  })

  test('the last-run counts: every name found, and how many the saved policy would scan', async () => {
    h.graphNames = [
      { name: 'app.example.com', kind: 'recorded', reason: 'record_only', org: 'example.com', ips: ['203.0.113.1'], sources: ['ptr'] },
      { name: 'old.example.com', kind: 'recorded', reason: 'record_only', org: 'example.com', ips: ['203.0.113.1'], sources: ['ptr'] },
      { name: 'blog.other.test', kind: 'recorded', reason: 'record_only', org: 'other.test', ips: ['203.0.113.2'], sources: ['otx_passive_dns'] },
    ]
    h.findProject.mockResolvedValue(ipRow())
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.hostnamePolicy).toMatchObject({ recordedLastRun: 3, wouldScanLastRun: 1 })
    // The graph is read as the project's owner, for this project only.
    expect(h.graphRuns.every(p => p.pid === 'p1' && typeof p.uid === 'string' && p.uid !== '')).toBe(true)
    h.graphNames = []
  })

  test('an unconfirmed scan_all makes the project unstartable, with the reason', async () => {
    h.findProject.mockResolvedValue(ipRow({ ipHostnameMode: 'scan_all' }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.hostnamePolicy?.problem).toMatch(/not confirmed/)
    expect(r.startable).toBe(false)
  })

  test('the toggles the mode forces are reported as rewritten at scan start (D-20)', async () => {
    h.findProject.mockResolvedValue(ipRow({ ipHostnameMode: 'ip_only' }))
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.rewrittenAtScanStart).toEqual(expect.arrayContaining([
      { field: 'shodanReverseDns', written: true, willRun: false, why: 'forced by Hostnames on target IPs: ip_only' },
      { field: 'vhostSniUseGraphCandidates', written: true, willRun: false, why: 'forced by Hostnames on target IPs: ip_only' },
    ]))
    expect(r.rewrittenAtScanStart.map(x => x.field)).not.toContain('tlsxRevPtrSni')
  })

  test('a domain project has none', async () => {
    const r = await preflightScopeCheck(ctx(), 'p1')
    expect(r.scope.hostnamePolicy).toBeNull()
  })
})

