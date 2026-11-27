/**
 * Report generation and the RedAmon agent's own findings: what the narratives
 * receive and what the report row stores.
 *   - `condenseForAgent` carries `agentVulnerabilities` and a `status` on each
 *     of the agent's findings (a key it leaves out never reaches the model);
 *   - the stored metrics gain `agentVulnerabilities` and `agentProven`, which
 *     the /reports list reads;
 *   - agent findings never set `stepContent`: their table holds no step
 *     content, so a report with them still opens at Read.
 *
 * The guard, Prisma, fs, the data and the agent are doubles.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({
  create: vi.fn(), agentCall: vi.fn(), gather: vi.fn(),
}))

vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: async (_r: unknown, permission: string) => ({
    permission, effective: { userId: 'alice' },
    access: { project: { id: 'p1', userId: 'alice' }, level: 'owner', toggles: { rawData: true }, via: 'owner' },
  }),
}))
vi.mock('@/lib/prisma', () => ({
  default: {
    userSettings: { findUnique: async () => ({ featureModels: { report_narratives: 'gpt-5' } }) },
    report: { create: (...a: unknown[]) => h.create(...a) },
  },
}))
vi.mock('@/lib/featureAgentCall', () => ({ callFeatureAgent: (...a: unknown[]) => h.agentCall(...a) }))
vi.mock('@/lib/report/reportData', () => ({ gatherReportData: (...a: unknown[]) => h.gather(...a) }))
vi.mock('@/lib/report/reportTemplate', () => ({ generateReportHtml: () => '<html></html>' }))
vi.mock('fs', () => ({ writeFileSync: vi.fn(), mkdirSync: vi.fn(), existsSync: () => true }))

import { POST } from './route'

const agentFinding = (over: Record<string, unknown> = {}) => ({
  name: 'SQL injection in id', severity: 'critical', source: 'agent', category: 'sqli', cvssScore: null,
  matchedAt: 'https://app.example.test/orders/42', host: 'app.example.test', target: 'https://app.example.test',
  findingSource: 'RedAmon agent', agentProven: true, personConfirmed: false, agentParameter: 'id', agentHttpMethod: 'POST',
  evidence: 'EVIDENCE-MARKER', ...over,
})
const scannerFinding = {
  name: 'Missing HSTS', severity: 'low', source: 'security_check', category: 'headers', cvssScore: null,
  matchedAt: null, host: 'app.example.test', target: 'app.example.test', findingSource: 'Security Check',
}

function reportData(findings: unknown[], extra: Record<string, unknown> = {}) {
  const empty = new Proxy({}, { get: () => [] })
  return {
    project: { name: 'Proj', targetDomain: 'example.test' },
    metrics: { riskScore: 30, riskLabel: 'Low', exploitableCount: 1, agentVulnerabilities: 2, agentProven: 1 },
    graphOverview: empty, attackSurface: empty,
    vulnerabilities: { findings }, cveIntelligence: { cveChains: [], exploits: [], githubSecrets: [] },
    attackChains: { chains: [], exploitSuccesses: [] },
    remediations: [{ title: 'Fix', severity: 'high', affectedAssets: ['a.example.test'], affectedAssetCount: 9 }],
    trufflehog: { findings: [] }, secrets: {}, jsRecon: { findings: [] },
    supplyChain: { findings: [] }, graphqlScan: { findings: [] }, vhostSni: { findings: [] },
    tlsx: { findings: [], topIssuers: [] }, webCachePoison: { findings: [] },
    aiSurface: { findings: [], attackFindings: [] }, otx: { pulses: [] },
    fireteams: undefined,
    ...extra,
  }
}

const generate = () => POST(new NextRequest('http://localhost:3000/api/projects/p1/reports', { method: 'POST' }),
  { params: Promise.resolve({ id: 'p1' }) })
const sentData = () => (h.agentCall.mock.calls[0][0] as { body: { data: Record<string, unknown> } }).body.data

beforeEach(() => {
  vi.clearAllMocks()
  h.agentCall.mockResolvedValue({ ok: true, body: { executiveSummary: 'ok', model_used: 'gpt-5' } })
  h.create.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({ id: 'r1', ...data }))
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('condenseForAgent', () => {
  test('carries agentVulnerabilities, from the data the report gathered', async () => {
    const summary = {
      total: 2, proven: 1, personConfirmed: 0, bySeverity: [{ severity: 'critical', count: 1 }, { severity: 'medium', count: 1 }],
      top: [{ name: 'SQL injection in id', severity: 'critical', status: 'Demonstrated', target: 'https://app.example.test/orders/42', weakness: 'sqli' }],
    }
    h.gather.mockResolvedValue(reportData([agentFinding(), scannerFinding], { agentVulnerabilities: summary }))
    expect((await generate()).status).toBe(201)
    expect(sentData().agentVulnerabilities).toEqual(summary)
  })

  test('summarises the findings itself when the data predates the summary', async () => {
    h.gather.mockResolvedValue(reportData([agentFinding(), agentFinding({ name: 'XSS', agentProven: false, severity: 'medium' }), scannerFinding]))
    await generate()
    expect(sentData().agentVulnerabilities).toMatchObject({ total: 2, proven: 1, personConfirmed: 0 })
  })

  test('passes each agent finding\'s status, and none on a scanner finding', async () => {
    h.gather.mockResolvedValue(reportData([
      agentFinding(), agentFinding({ name: 'IDOR', agentProven: false, personConfirmed: true }),
      agentFinding({ name: 'XSS', agentProven: false }), scannerFinding,
    ]))
    await generate()
    const findings = (sentData().vulnerabilities as { findings: Array<Record<string, unknown>> }).findings
    expect(findings.map(f => f.status)).toEqual(['Demonstrated', 'Confirmed by a person', 'Candidate', undefined])
    expect(findings[3]).not.toHaveProperty('status')
    // Names and places only: the evidence the gathered row may hold stays out.
    expect(JSON.stringify(sentData())).not.toContain('EVIDENCE-MARKER')
  })

  test('carries each remediation\'s host count beside its five listed hosts', async () => {
    h.gather.mockResolvedValue(reportData([scannerFinding]))
    await generate()
    expect((sentData().remediations as Array<Record<string, unknown>>)[0]).toMatchObject({ affectedAssets: ['a.example.test'], affectedAssetCount: 9 })
  })
})

describe('the stored metrics', () => {
  test('gain the agent counts', async () => {
    h.gather.mockResolvedValue(reportData([agentFinding(), scannerFinding]))
    await generate()
    expect(h.create.mock.calls[0][0].data.metrics).toMatchObject({ agentVulnerabilities: 2, agentProven: 1, exploitableCount: 1 })
  })

  test('agent findings do not set stepContent', async () => {
    h.gather.mockResolvedValue(reportData([agentFinding(), agentFinding({ name: 'XSS', agentProven: false })]))
    await generate()
    expect(h.create.mock.calls[0][0].data.metrics).toMatchObject({ stepContent: false })
  })

  test('a report without agent findings stores zeros, never a missing key the list would misread', async () => {
    h.gather.mockResolvedValue(reportData([scannerFinding], { metrics: { riskScore: 1, riskLabel: 'Low' } }))
    await generate()
    expect(h.create.mock.calls[0][0].data.metrics).toMatchObject({ agentVulnerabilities: 0, agentProven: 0 })
  })
})
