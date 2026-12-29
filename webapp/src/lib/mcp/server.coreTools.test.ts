/**
 * A Core plugin's MCP tools, through a real client: the example's is listed and answers, and
 * nothing a plugin registers can replace a core tool or run before the core's own checks.
 *
 * @vitest-environment node
 */
import { beforeEach, afterEach, expect, test, vi } from 'vitest'

const h = vi.hoisted(() => ({ audit: vi.fn(), run: vi.fn(), access: vi.fn(), coreAccess: vi.fn(), job: vi.fn() }))

vi.mock('@/lib/prisma', () => ({ default: { mcpAccessToken: { update: () => Promise.resolve() } } }))
vi.mock('@/lib/audit', () => ({ writeAudit: (...a: unknown[]) => h.audit(...a) }))
vi.mock('@/lib/mcpAuth', async (orig) => ({
  ...(await orig<typeof import('@/lib/mcpAuth')>()),
  assertMcpProjectAccess: (...a: unknown[]) => h.access(...a),
}))
vi.mock('@/lib/corePlugins/requireCoreAccess', () => ({ requireCoreAccess: (...a: unknown[]) => h.coreAccess(...a) }))
// The real one reads server.generated, whose double below waits for the example, which imports this.
vi.mock('@/lib/coreHooks/orchestrator', () => ({ readPluginJob: h.job, callPluginRoute: vi.fn() }))
vi.mock('@/lib/corePlugins/maintenance', () => import('@/lib/corePlugins/__testing__/maintenance'))
vi.mock('@/lib/corePlugins/index.generated', () => {
  const plugin = (id: string) => ({ id, version: '1.0.0', displayName: id })
  return {
    CORE_PLUGINS: [plugin('example-core-plugin'), plugin('demo')],
    CORE_PLUGIN_ENTRIES: [],
  }
})
vi.mock('@/lib/corePlugins/server.generated', async () => {
  const { z } = await import('zod')
  const { default: register } = await import('@core-plugin-example/server')
  return { CORE_RECORD: null, CORE_PLUGIN_SERVER_ENTRIES: [
    { id: 'example-core-plugin', register },
    {
      id: 'demo',
      register: (hooks: import('@/lib/coreHooks/server').ServerHooks) => {
        const tool = (name: string) => ({
          name, title: name, level: 'W', effect: 'destructive', scopes: ['recon:settings'],
          description: 'A tool of a plugin made by this test, which overwrites something of a project.',
          input: { note: z.string() }, run: h.run,
        }) as const
        hooks.addMcpTool(tool('demo_overwrite'))
        hooks.addMcpTool({ ...tool('demo_stop'), action: 'stop' })
        hooks.addMcpTool(tool('list_projects'))
        hooks.addMcpTool(tool('kali_exec'))
      },
    },
  ] }
})

import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { INSTALLING, coreOperationRefusal } from '@/lib/corePlugins/__testing__/maintenance'
import { McpAccessDenied, McpLevelDenied, __resetRateLimiter } from '@/lib/mcpAuth'
import { SCOPES_META_KEY, buildMcpServer } from './server'

async function connect(scopes: string[]) {
  const server = buildMcpServer({
    token: { tokenId: 't1', userId: 'bob', tokenPrefix: 'rdmn_mcp_aaaaaaaa', name: 'x', scopes: scopes as never },
  })
  const client = new Client({ name: 'test', version: '1.0.0' }, { capabilities: {} })
  const [a, b] = InMemoryTransport.createLinkedPair()
  await Promise.all([server.connect(b), client.connect(a)])
  return client
}
const text = (r: unknown) => (r as { content: { text: string }[] }).content[0].text
const overwrite = { name: 'demo_overwrite', arguments: { projectId: 'p1', note: 'NOTE-MARKER' } }

let errors: ReturnType<typeof vi.spyOn>
beforeEach(() => {
  vi.stubEnv('MCP_KALI_EXEC_ENABLED', 'false')
  h.audit.mockReset()
  h.run.mockReset().mockResolvedValue({ done: true })
  h.access.mockReset().mockResolvedValue({ id: 'p1', userId: 'alice' })
  h.coreAccess.mockReset().mockResolvedValue(null)
  h.job.mockReset().mockImplementation(async () => Response.json({ status: 'idle' }))
  __resetRateLimiter()
  errors = vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => { vi.unstubAllEnvs(); vi.restoreAllMocks() })

test('a plugin’s tools come after the core’s, with their scopes and annotations', async () => {
  const { tools } = await (await connect([])).listTools()
  expect(tools.slice(-5).map((t) => t.name)).toEqual(
    ['example_status', 'example_write_note', 'example_clear_note', 'demo_overwrite', 'demo_stop'])
  expect(tools.at(-5)).toMatchObject({
    annotations: { readOnlyHint: true, destructiveHint: false },
    _meta: { [SCOPES_META_KEY]: { required: ['recon:read'] } },
    inputSchema: { required: ['projectId'] },
  })
  expect(tools.at(-1)!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true })
})

test('a name of the core’s is left out, one of a withdrawn tool included', async () => {
  const { tools } = await (await connect([])).listTools()
  expect(tools.filter((t) => t.name === 'list_projects')).toHaveLength(1)
  expect(tools.find((t) => t.name === 'list_projects')!.title).not.toBe('list_projects')
  expect(tools.some((t) => t.name === 'kali_exec')).toBe(false)
  expect(errors).toHaveBeenCalledWith(expect.stringContaining('kali_exec'))
})

test('MCP_DISABLED_TOOLS withdraws a plugin’s tool too', async () => {
  vi.stubEnv('MCP_DISABLED_TOOLS', 'example_status')
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  const { tools } = await (await connect([])).listTools()
  expect(tools.some((t) => t.name === 'example_status')).toBe(false)
})

test('the example answers for the project the core resolved', async () => {
  const result = await (await connect(['recon:read'])).callTool({ name: 'example_status', arguments: { projectId: 'p1' } })
  expect(JSON.parse(text(result))).toEqual({ installed: true, projectId: 'p1', job: 'idle' })
  expect(h.access).toHaveBeenCalledWith(expect.anything(), 'p1', 'R')
})

test('the plugin gets the owner as the tenant and the token’s person as the actor, and no projectId in its arguments', async () => {
  await (await connect(['recon:settings'])).callTool(overwrite)
  expect(h.access).toHaveBeenCalledWith(expect.anything(), 'p1', 'W')
  expect(h.run).toHaveBeenCalledWith({ note: 'NOTE-MARKER' }, { projectId: 'p1', userId: 'alice', actorId: 'bob' })
  expect(JSON.stringify(h.audit.mock.calls)).not.toContain('NOTE-MARKER')
  expect(h.audit.mock.calls[0][0]).toMatchObject({ action: 'mcp.demo_overwrite', targetId: 'p1', after: { outcome: 'ok' } })
})

test.each([
  ['a scope the token lacks', ['recon:read'], null, 'scope_denied'],
  ['a project it does not reach', ['recon:settings'], () => new McpAccessDenied('p1'), 'access_denied'],
  ['a project it reaches at a lower level', ['recon:settings'], () => new McpLevelDenied('W' as never), 'level_denied'],
])('%s: refused before the plugin’s code runs', async (_case, scopes, error, outcome) => {
  if (error) h.access.mockRejectedValue(error())
  const result = await (await connect(scopes)).callTool(overwrite)
  expect(result.isError).toBe(true)
  expect(h.run).not.toHaveBeenCalled()
  expect(h.audit.mock.calls[0][0]).toMatchObject({ after: { outcome } })
})

test('a locked plugin’s tool is refused in the core’s words, asked by what a call does', async () => {
  h.coreAccess.mockImplementation(async (_plugin: string, action: string) =>
    action === 'change' ? { status: 403, code: 'core_access_locked', error: 'Access to Demo has ended.' } : null)
  const client = await connect(['recon:settings', 'recon:read'])
  const refused = await client.callTool(overwrite)
  expect([refused.isError, text(refused)]).toEqual([true, expect.stringContaining('Access to Demo has ended.')])
  expect(h.run).not.toHaveBeenCalled()
  expect((await client.callTool({ ...overwrite, name: 'demo_stop' })).isError).toBeFalsy()
  expect((await client.callTool({ name: 'example_status', arguments: { projectId: 'p1' } })).isError).toBeFalsy()
  expect(h.coreAccess.mock.calls).toEqual([['demo', 'change'], ['demo', 'stop'], ['example-core-plugin', 'read']])
})

test('while a Core operation is under way a tool that writes waits, and one that reads answers', async () => {
  coreOperationRefusal.mockResolvedValue(INSTALLING)
  const client = await connect(['recon:settings', 'recon:read'])
  const refused = await client.callTool(overwrite)
  expect([refused.isError, text(refused)]).toEqual([true, expect.stringContaining(INSTALLING.error)])
  expect(h.run).not.toHaveBeenCalled()
  expect((await client.callTool({ name: 'example_status', arguments: { projectId: 'p1' } })).isError).toBeFalsy()
  coreOperationRefusal.mockResolvedValue(null)
})

test('a tool that throws answers a plain error, never the exception', async () => {
  h.run.mockRejectedValue(new Error('SECRET-MARKER at /some/path'))
  const result = await (await connect(['recon:settings'])).callTool(overwrite)
  expect(result.isError).toBe(true)
  expect(text(result)).not.toContain('SECRET-MARKER')
})
