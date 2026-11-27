/**
 * `list_findings` through the real MCP server: the `foundBy` argument a client
 * sends must reach the graph, and the rows must say who found each finding.
 *
 * findingTools.test.ts pins `listFindings` itself. This owns the hop above it,
 * the registered handler, which maps each argument by name: a filter the
 * schema advertises and the handler forgets is silently dropped, and the
 * caller reads the unfiltered list, with its unfiltered total, as the answer.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'

const h = vi.hoisted(() => ({ fetch: vi.fn() }))

vi.mock('@/lib/prisma', () => ({
  default: {
    project: { findUnique: async () => ({ id: 'p1', userId: 'owner' }) },
    triageRun: { findMany: async () => [{ status: 'completed', finishedAt: new Date() }] },
    mcpAccessToken: { update: () => Promise.resolve() },
  },
}))
vi.mock('@/lib/audit', () => ({ writeAudit: vi.fn() }))

import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'

import { __resetRateLimiter } from '@/lib/mcpAuth'
import { FOUND_BY } from '@/lib/triage/actions'
import { buildMcpServer } from './server'
import { __resetAgentVersionWarning } from './triageGraph'
import type { McpContext } from './tools'

const ctx: McpContext = {
  token: { tokenId: 't1', userId: 'owner', tokenPrefix: 'rdmn_mcp_aaaaaaaa',
           name: 'found-by', scopes: ['recon:read'] as never },
}

async function withClient<T>(fn: (client: Client) => Promise<T>): Promise<T> {
  const server = buildMcpServer(ctx)
  const client = new Client({ name: 'found-by-test', version: '1.0.0' }, { capabilities: {} })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)])
  try {
    return await fn(client)
  } finally {
    await client.close()
    await server.close()
  }
}

const agentBodies = () =>
  h.fetch.mock.calls.map(c => JSON.parse((c[1] as RequestInit).body as string) as Record<string, unknown>)

beforeEach(() => {
  vi.clearAllMocks()
  __resetRateLimiter()
  __resetAgentVersionWarning()
  vi.stubGlobal('fetch', h.fetch)
  h.fetch.mockResolvedValue({
    ok: true,
    json: async () => ({
      findings: [{
        id: 'a1', label: 'Vulnerability', name: 'SSRF via url', severity: 'high', source: 'agent',
        found_by: 'agent', agent_proven: true, section: 0, triage_run_id: 'r1',
      }],
      total: 4,
    }),
  })
})

describe('list_findings foundBy through the server', () => {
  test('the advertised argument takes exactly the board\'s values', async () => {
    const { tools } = await withClient(c => c.listTools())
    const schema = tools.find(t => t.name === 'list_findings')!.inputSchema as {
      properties: Record<string, { enum?: string[] }>
    }
    expect(schema.properties.foundBy.enum).toEqual([...FOUND_BY])
  })

  test('foundBy reaches the graph, and the row says who found it and whether it was demonstrated', async () => {
    const result = await withClient(c => c.callTool({
      name: 'list_findings', arguments: { projectId: 'p1', foundBy: 'agent' },
    }))
    expect(result.isError).toBeFalsy()
    expect(agentBodies()).toEqual([expect.objectContaining({ op: 'list_findings', found_by: 'agent' })])
    const body = JSON.parse((result.content as Array<{ text: string }>)[0].text)
    expect(body.total).toBe(4)
    expect(body.findings[0]).toMatchObject({ id: 'a1', foundBy: 'agent', agent_proven: true })
  })

  test('without foundBy nothing is pushed down', async () => {
    await withClient(c => c.callTool({ name: 'list_findings', arguments: { projectId: 'p1' } }))
    expect(agentBodies()[0]).not.toHaveProperty('found_by')
  })

  test('an unknown foundBy is refused before the graph is asked', async () => {
    const result = await withClient(c => c.callTool({
      name: 'list_findings', arguments: { projectId: 'p1', foundBy: 'humans' },
    }).then(r => r, (e: Error) => ({ isError: true, content: [{ text: e.message }] })))
    expect(result.isError).toBe(true)
    expect(h.fetch).not.toHaveBeenCalled()
  })
})
