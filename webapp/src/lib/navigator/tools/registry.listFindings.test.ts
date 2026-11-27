/**
 * AI Navigator's list_findings hands its arguments to the MCP `listFindings`
 * unchanged, `foundBy` included, so the agent route filters before the cap and
 * the total stays exact. The MCP function is replaced here; registry.test.ts
 * calls the real one for its scopes.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi } from 'vitest'

const h = vi.hoisted(() => ({ listFindings: vi.fn() }))

vi.mock('@/lib/prisma', () => ({ default: {}, prisma: {} }))
vi.mock('@/lib/mcp/findingTools', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/mcp/findingTools')>()),
  listFindings: (...a: unknown[]) => h.listFindings(...a),
}))

import { navigatorTool } from './registry'
import { navigatorMcpContext } from './sessionContext'

describe('list_findings passes Found by through', () => {
  test.each(['agent', 'scanners'])('foundBy %s reaches listFindings', async (foundBy) => {
    h.listFindings.mockReset()
    h.listFindings.mockResolvedValue({ findings: [], total: 0 })
    const mcp = navigatorMcpContext({ personId: 'p1', projectId: 'P1', actorId: null, scopes: ['recon:read'] as never })
    await navigatorTool('list_findings')!.handler(
      { mcp, projectId: 'P1', tenantId: 'owner' }, { foundBy, severity: 'high', limit: 5 })
    expect(h.listFindings).toHaveBeenCalledOnce()
    const [ctx, projectId, args] = h.listFindings.mock.calls[0]
    expect(ctx).toBe(mcp)
    expect(projectId).toBe('P1')
    expect(args).toMatchObject({ foundBy, severity: 'high', limit: 5 })
  })

  test('without foundBy nothing is narrowed', async () => {
    h.listFindings.mockReset()
    h.listFindings.mockResolvedValue({ findings: [], total: 0 })
    const mcp = navigatorMcpContext({ personId: 'p1', projectId: 'P1', actorId: null, scopes: ['recon:read'] as never })
    await navigatorTool('list_findings')!.handler({ mcp, projectId: 'P1', tenantId: 'owner' }, {})
    expect(h.listFindings.mock.calls[0][2].foundBy).toBeUndefined()
  })
})
