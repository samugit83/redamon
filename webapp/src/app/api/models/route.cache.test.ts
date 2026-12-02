/**
 * POST /api/models keeps each person's list for five minutes (SET-1, P3-4): one agent listing for
 * every picker, never one person's list for another, never a list built on provider rows that
 * changed, and never a key in what it keeps.
 *
 * Run: npx vitest run --no-file-parallelism src/app/api/models/route.cache.test.ts
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'

const KEY_A = 'sk-test-CANARY-user-a-0000'
const KEY_B = 'sk-test-CANARY-user-b-0000'
const h = vi.hoisted(() => ({ user: 'user-a' }))
const findMany = vi.fn()
const agentFetch = vi.fn()

vi.mock('@/lib/authz/guards', () => ({
  requirePermission: async () => ({ effective: { userId: h.user } }),
}))
vi.mock('@/lib/session', () => ({ getAuthzIdentity: async () => null }))
vi.mock('@/lib/instanceProviders/entitlement', () => ({
  instanceProvidersInForce: () => false,
  entitledInstanceProviders: async () => [],
}))
vi.mock('@/lib/prisma', () => ({ default: { userLlmProvider: { findMany: (...a: unknown[]) => findMany(...a) } } }))
vi.mock('@/lib/agentFetch', async (orig) => ({
  ...((await orig()) as Record<string, unknown>),
  agentFetch: (...a: unknown[]) => agentFetch(...a),
}))

import { POST } from './route'
import { forgetModelLists, MODEL_LIST_TTL_MS, resetModelListCache } from '@/lib/modelListCache'

const rowsOf: Record<string, Array<Record<string, unknown>>> = {}
const row = (user: string, id: string, apiKey: string, updatedAt = new Date('2026-01-01T00:00:00Z')) =>
  ({ id, userId: user, providerType: 'anthropic', name: id, apiKey, updatedAt })

const post = () => POST(new Request('http://x/api/models', { method: 'POST', body: JSON.stringify({ userId: h.user }) }) as never)

/** The agent names each listed provider's model after the row, so an answer shows whose rows it is. */
function agentLists(gate?: Promise<void>) {
  agentFetch.mockImplementation(async (_path: string, init: RequestInit) => {
    await gate
    const { providers } = JSON.parse(String(init.body)) as { providers: Array<{ id: string }> | null }
    const groups: Record<string, unknown[]> = {}
    for (const p of providers ?? []) groups[p.id] = [{ id: `model-of-${p.id}`, name: p.id, context_length: null, description: '' }]
    return new Response(JSON.stringify(groups), { status: 200 })
  })
}

beforeEach(() => {
  resetModelListCache()
  h.user = 'user-a'
  rowsOf['user-a'] = [row('user-a', 'prov-a', KEY_A)]
  rowsOf['user-b'] = [row('user-b', 'prov-b', KEY_B)]
  findMany.mockReset().mockImplementation(async ({ where }: { where: { userId: string } }) => rowsOf[where.userId] ?? [])
  agentFetch.mockReset()
  agentLists()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('the model list cache of POST /api/models', () => {
  test('a second read by the same person is served without asking the agent', async () => {
    const first = await (await post()).json()
    const second = await (await post()).json()
    expect(second).toEqual(first)
    expect(first).toEqual({ 'prov-a': [expect.objectContaining({ id: 'model-of-prov-a' })] })
    expect(agentFetch).toHaveBeenCalledTimes(1)
  })

  test("user A's cached list is never served to user B", async () => {
    await post()
    h.user = 'user-b'
    const forB = await (await post()).json()
    expect(forB).toEqual({ 'prov-b': [expect.objectContaining({ id: 'model-of-prov-b' })] })
    expect(JSON.stringify(forB)).not.toContain('prov-a')
    expect(agentFetch).toHaveBeenCalledTimes(2)
  })

  test('requests that arrive while a listing runs share it: one agent call', async () => {
    let release!: () => void
    agentLists(new Promise<void>((r) => { release = r }))
    const pending = [post(), post(), post()]
    await vi.waitFor(() => expect(agentFetch).toHaveBeenCalledTimes(1))
    release()
    const answers = await Promise.all(pending.map(async (p) => (await p).json()))
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1)
    expect(agentFetch).toHaveBeenCalledTimes(1)
  })

  test('a shared failure answers every waiter, and is not kept', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => { release = r })
    agentFetch.mockImplementation(async () => {
      await gate
      return new Response(JSON.stringify({ error: 'down' }), { status: 500 })
    })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const pending = [post(), post()]
    await vi.waitFor(() => expect(agentFetch).toHaveBeenCalledTimes(1))
    release()
    const [a, b] = await Promise.all(pending)
    expect([a.status, b.status]).toEqual([503, 503])
    expect((await a.json()).code).toBe('agent_error')
    expect((await b.json()).code).toBe('agent_error')
    agentLists()
    expect((await post()).status).toBe(200)
    expect(agentFetch).toHaveBeenCalledTimes(2)
  })

  test('a provider added, edited or removed is listed again at once', async () => {
    await post()
    rowsOf['user-a'] = [...rowsOf['user-a'], row('user-a', 'prov-a2', 'sk-test-second')]
    expect(Object.keys(await (await post()).json())).toEqual(['prov-a', 'prov-a2'])
    rowsOf['user-a'] = [row('user-a', 'prov-a', 'sk-test-rotated', new Date('2026-02-01T00:00:00Z'))]
    await post()
    rowsOf['user-a'] = []
    expect(await (await post()).json()).toEqual({})
    expect(agentFetch).toHaveBeenCalledTimes(4)
  })

  test("forgetModelLists (the provider routes' call) drops only that person's entries", async () => {
    await post()
    h.user = 'user-b'
    await post()
    forgetModelLists('user-a')
    await post()
    expect(agentFetch).toHaveBeenCalledTimes(2)
    h.user = 'user-a'
    await post()
    expect(agentFetch).toHaveBeenCalledTimes(3)
  })

  test('a listing that started before the provider change is not kept', async () => {
    let release!: () => void
    agentLists(new Promise<void>((r) => { release = r }))
    const pending = post()
    await vi.waitFor(() => expect(agentFetch).toHaveBeenCalledTimes(1))
    forgetModelLists('user-a')
    release()
    await pending
    agentLists()
    await post()
    expect(agentFetch).toHaveBeenCalledTimes(2)
  })

  test('an entry expires after five minutes', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-03-01T10:00:00Z'))
    await post()
    vi.setSystemTime(new Date(Date.now() + MODEL_LIST_TTL_MS - 1_000))
    await post()
    expect(agentFetch).toHaveBeenCalledTimes(1)
    vi.setSystemTime(new Date(Date.now() + 2_000))
    await post()
    expect(agentFetch).toHaveBeenCalledTimes(2)
  })

  test('what the cache keeps and answers carries no key', async () => {
    const answers = [await (await post()).text(), await (await post()).text()]
    for (const text of answers) {
      expect(text).not.toContain(KEY_A)
      expect(text).not.toContain('apiKey')
    }
    // The key went to the agent, in the body, once.
    expect(String(agentFetch.mock.calls[0][1].body)).toContain(KEY_A)
    expect(agentFetch).toHaveBeenCalledTimes(1)
  })
})
