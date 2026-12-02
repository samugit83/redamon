/**
 * Provider create, update and delete drop the account's cached model lists (P3-4), so the pickers'
 * next POST /api/models lists the providers as they are now, and a refused write drops nothing.
 *
 * Run: npx vitest run --no-file-parallelism "src/app/api/users/[id]/llm-providers/modelListCache.drop.test.ts"
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

const h = vi.hoisted(() => ({ sessionUser: 'owner-1' as string | null }))
const created = vi.fn()
const updated = vi.fn()
const deleted = vi.fn()
const ROW = { id: 'p1', userId: 'owner-1', providerType: 'anthropic', name: 'Mine', apiKey: 'sk-test-0000', baseUrl: '' }

vi.mock('@/lib/authz/selfService', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overSelfService()))
vi.mock('@/lib/prisma', () => ({
  default: {
    userLlmProvider: {
      create: async (a: unknown) => { created(a); return ROW },
      update: async (a: unknown) => { updated(a); return ROW },
      findFirst: async () => ROW,
      count: async () => 0,
    },
    user: { findUnique: async () => ({ id: 'owner-1' }) },
    $transaction: async (fn: (tx: unknown) => unknown) => fn({
      project: { updateMany: async () => ({ count: 0 }) },
      userLlmProvider: { delete: async (a: unknown) => { deleted(a); return ROW } },
    }),
  },
}))
vi.mock('@/lib/session', () => {
  const own = async (id: string) => (h.sessionUser === id ? null : NextResponse.json({ error: 'Forbidden' }, { status: 403 }))
  return {
    getSession: async () => (h.sessionUser ? { userId: h.sessionUser, role: 'user' } : null),
    isInternalRequest: () => false,
    actsAsAccount: async () => false,
    requireAccountWrite: own,
    requireUserAccess: async (_req: unknown, id: string) => own(id),
  }
})
vi.mock('@/lib/authz/stepUp', () => ({ requireStepUp: async () => null }))

import { POST } from './route'
import { PUT, DELETE } from './[providerId]/route'
import { cachedModelList, resetModelListCache } from '@/lib/modelListCache'

const load = vi.fn(async () => ({ Anthropic: [{ id: 'claude-x' }] }))
const listFor = (userId: string) => cachedModelList(userId, 'own:account', 'p1@0', load)
const json = (method: string, url: string, body?: unknown) =>
  new NextRequest(url, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })

beforeEach(async () => {
  resetModelListCache()
  h.sessionUser = 'owner-1'
  load.mockClear()
  created.mockClear(); updated.mockClear(); deleted.mockClear()
  await listFor('owner-1')
  await listFor('someone-else')
  expect(load).toHaveBeenCalledTimes(2)
})

const writes = {
  create: () => POST(json('POST', 'http://x/api/users/owner-1/llm-providers', { providerType: 'anthropic', name: 'New', apiKey: 'sk-test-1111' }),
    { params: Promise.resolve({ id: 'owner-1' }) }),
  update: () => PUT(json('PUT', 'http://x/api/users/owner-1/llm-providers/p1', { name: 'Renamed' }),
    { params: Promise.resolve({ id: 'owner-1', providerId: 'p1' }) }),
  delete: () => DELETE(json('DELETE', 'http://x/api/users/owner-1/llm-providers/p1'),
    { params: Promise.resolve({ id: 'owner-1', providerId: 'p1' }) }),
}

describe('provider writes drop the cached model lists', () => {
  test.each(Object.keys(writes) as Array<keyof typeof writes>)('a %s lists the account again, and no one else', async (write) => {
    const res = await writes[write]()
    expect(res.status).toBeLessThan(300)
    await listFor('owner-1')
    expect(load).toHaveBeenCalledTimes(3)
    await listFor('someone-else')
    expect(load).toHaveBeenCalledTimes(3)
  })

  test.each(Object.keys(writes) as Array<keyof typeof writes>)('a refused %s keeps the list', async (write) => {
    h.sessionUser = 'stranger'
    const res = await writes[write]()
    expect(res.status).toBe(403)
    expect(created).not.toHaveBeenCalled()
    expect(updated).not.toHaveBeenCalled()
    expect(deleted).not.toHaveBeenCalled()
    await listFor('owner-1')
    expect(load).toHaveBeenCalledTimes(2)
  })
})
