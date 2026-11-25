/**
 * The Insights v2 routes ask for `graph:read` on their project (plan §5): every
 * one reads the project's graph. Real guard, can() and registry; the session,
 * Prisma, the graph and the orchestrator are doubles (routePermissionCases.ts).
 * The findings charts also need `triage:read`, which insights.routes.test.ts
 * proves on top of this.
 *
 * @vitest-environment node
 */
import { vi } from 'vitest'

const h = vi.hoisted(() => ({
  identity: vi.fn(), projects: new Map<string, { id: string; userId: string }>(),
  downstream: vi.fn(), upstream: vi.fn(), models: {} as Record<string, unknown>,
}))
vi.mock('@/lib/session', async (orig) => ({
  ...(await orig<typeof import('@/lib/session')>()),
  getAuthzIdentity: (...a: unknown[]) => h.identity(...a),
}))
vi.mock('@/lib/prisma', async () => ({ default: (await import('@/lib/authz/__testing__/routePermissionCases')).authPrisma(h) }))
vi.mock('@/lib/authz/guards', async (orig) => {
  const real = await orig<typeof import('@/lib/authz/guards')>()
  return { ...real, requirePermission: vi.fn(real.requirePermission) }
})
vi.mock('@/app/api/graph/neo4j', () => ({ getGraphSession: (...a: unknown[]) => h.upstream('neo4j', ...a) }))
vi.mock('@/lib/triageRun', () => ({ latestPublishedRunId: async () => null, findLiveTriageRun: async () => null }))

import { describeRoutePermissions, OWNED_PROJECT, type RouteCase } from '@/lib/authz/__testing__/routePermissionCases'
import { setFlagsForTests } from '@/lib/authz/flags'
import { clearCapabilityCachesForTests } from '@/lib/authz/capabilities'
import { clearInstanceRootCacheForTests } from '@/lib/authz/root'

type Mod = Record<string, unknown>
const q = { projectId: OWNED_PROJECT }
const read = (route: string, load: () => Promise<Mod>): RouteCase => ({
  route, permission: 'graph:read', params: {}, query: q, handler: async () => (await load()).GET as never,
})

describeRoutePermissions('Insights v2', [
  read('GET /api/insights/summary', () => import('./summary/route')),
  read('GET /api/insights/findings', () => import('./findings/route')),
  read('GET /api/insights/cves', () => import('./cves/route')),
  read('GET /api/insights/surface', () => import('./surface/route')),
  read('GET /api/insights/chains', () => import('./chains/route')),
], h, {
  setFlags: setFlagsForTests,
  clearCaches: () => { clearCapabilityCachesForTests(); clearInstanceRootCacheForTests() },
})
