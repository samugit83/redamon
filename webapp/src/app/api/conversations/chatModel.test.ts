/**
 * Each chat keeps its own agent model (lib/conversationModel.ts): a new chat starts on its project's
 * model (POST /api/conversations), or on the one its author picked before the first message, and
 * only its author changes it afterwards (PUT /api/conversations/by-session/[sessionId]/model), never
 * the project's. The pick rule itself is proved in lib/authz/chatModelPick.test.ts; here, that both
 * routes apply it and write only the one chat.
 *
 * Run: npx vitest run --no-file-parallelism src/app/api/conversations/chatModel.test.ts
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'
import type { PermissionContext } from '@/lib/authz/guards'
import type { ProjectAccess } from '@/lib/authz/projectAccess'

const h = vi.hoisted(() => ({
  auth: null as unknown,
  guard: null as unknown,
  readOnly: null as unknown,
  projectModel: 'claude-opus-4-6' as string | null,
  create: vi.fn(),
  update: vi.fn(),
  projectFind: vi.fn(),
}))

vi.mock('@/lib/prisma', () => ({
  default: {
    conversation: {
      create: (...a: unknown[]) => h.create(...a),
      update: (...a: unknown[]) => h.update(...a),
    },
    project: { findUnique: (...a: unknown[]) => h.projectFind(...a) },
  },
}))
vi.mock('@/lib/access', () => ({
  requireEffectiveUser: async () => ({ userId: 'u1' }),
  requireConversationAccessBySession: async () => h.guard,
}))
vi.mock('@/lib/authz/guards', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/guards')>()),
  requirePermission: async () => h.auth,
}))
vi.mock('@/lib/authz/conversationAccess', async (orig) => ({
  ...(await orig<typeof import('@/lib/authz/conversationAccess')>()),
  readOnlyConversationRefusal: async () => h.readOnly,
}))

import { POST as createChat } from './route'
import { PUT as setChatModel } from './by-session/[sessionId]/model/route'

const PROJECT = { id: 'p1', userId: 'owner' }
function auth(access: Partial<ProjectAccess>, capabilities: string[] = ['agent:chat', 'agent:loop']): PermissionContext {
  return {
    effective: { userId: 'u1' },
    permission: 'agent:chat',
    capabilities: new Set(capabilities),
    access: { project: PROJECT, toggles: { rawData: false }, ...access } as ProjectAccess,
  } as unknown as PermissionContext
}
const OWNER = auth({ level: 'owner' })
const WRITER = auth({ level: 'write', toggles: { rawData: false, useAgent: true, manage: false } })

function json(url: string, method: string, body: unknown, origin = 'http://redamon.local:3000'): NextRequest {
  return new NextRequest(url, {
    method,
    headers: { host: 'redamon.local:3000', origin, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
}
const put = (body: unknown, origin?: string) => setChatModel(
  json('http://redamon.local:3000/api/conversations/by-session/s1/model', 'PUT', body, origin),
  { params: Promise.resolve({ sessionId: 's1' }) },
)
const post = (body: unknown) => createChat(json('http://redamon.local:3000/api/conversations', 'POST', body))

beforeEach(() => {
  h.auth = OWNER
  h.guard = { conversation: { id: 'c1', userId: 'u1', projectId: 'p1' } }
  h.readOnly = null
  h.projectModel = 'claude-opus-4-6'
  h.projectFind.mockImplementation(async () => (h.projectModel === null ? null : { agentOpenaiModel: h.projectModel }))
  h.create.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({ id: 'c-new', ...data }))
  h.update.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({ id: 'c1', sessionId: 's1', ...data }))
})
afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllEnvs()
})

describe('POST /api/conversations: a new chat takes its model', () => {
  test("no pick: the project's model as it is now", async () => {
    const res = await post({ projectId: 'p1', sessionId: 's-new' })
    expect(res.status).toBe(201)
    expect(h.create).toHaveBeenCalledWith({ data: { projectId: 'p1', userId: 'u1', sessionId: 's-new', agentModel: 'claude-opus-4-6' } })
  })

  test("a pick equal to the project's model is no pick: a writer below Manage still starts a chat", async () => {
    h.auth = WRITER
    const res = await post({ projectId: 'p1', sessionId: 's-new', agentModel: 'claude-opus-4-6' })
    expect(res.status).toBe(201)
    expect(h.create.mock.calls[0][0].data.agentModel).toBe('claude-opus-4-6')
  })

  test('the owner starts a chat on another model, trimmed', async () => {
    const res = await post({ projectId: 'p1', sessionId: 's-new', agentModel: '  gpt-5  ' })
    expect(res.status).toBe(201)
    expect(h.create.mock.calls[0][0].data.agentModel).toBe('gpt-5')
  })

  test('a writer below Manage cannot start a chat on another model: nothing is created', async () => {
    h.auth = WRITER
    const res = await post({ projectId: 'p1', sessionId: 's-new', agentModel: 'gpt-5' })
    expect(res.status).toBe(403)
    expect(h.create).not.toHaveBeenCalled()
  })

  test('Agent in the Loop as the first pick follows its switch', async () => {
    vi.stubEnv('AGENT_IN_THE_LOOP_ENABLED', 'false')
    expect((await post({ projectId: 'p1', sessionId: 's-a', agentModel: 'loop/mcp' })).status).toBe(400)
    vi.stubEnv('AGENT_IN_THE_LOOP_ENABLED', 'true')
    expect((await post({ projectId: 'p1', sessionId: 's-b', agentModel: 'loop/mcp' })).status).toBe(201)
    expect(h.create).toHaveBeenCalledTimes(1)
    expect(h.create.mock.calls[0][0].data.agentModel).toBe('loop/mcp')
  })
})

describe('PUT /api/conversations/by-session/[sessionId]/model: one chat changes, nothing else', () => {
  test("the author changes their chat's model: only that row is written", async () => {
    const res = await put({ agentModel: 'gpt-5' })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ id: 'c1', sessionId: 's1', agentModel: 'gpt-5' })
    expect(h.update).toHaveBeenCalledWith({
      where: { id: 'c1' }, data: { agentModel: 'gpt-5' }, select: { id: true, sessionId: true, agentModel: true },
    })
    expect(h.projectFind).not.toHaveBeenCalled()
  })

  test("someone else's chat answers as the guard does, and nothing is written", async () => {
    h.guard = NextResponse.json({ error: 'Not found' }, { status: 404 })
    expect((await put({ agentModel: 'gpt-5' })).status).toBe(404)
    expect(h.update).not.toHaveBeenCalled()
  })

  test('a read-only chat (its author deleted) keeps its model', async () => {
    h.readOnly = NextResponse.json({ code: 'conversation_read_only' }, { status: 409 })
    expect((await put({ agentModel: 'gpt-5' })).status).toBe(409)
    expect(h.update).not.toHaveBeenCalled()
  })

  test('below Manage, from another site, or not a model id: refused before the write', async () => {
    h.auth = WRITER
    expect((await put({ agentModel: 'gpt-5' })).status).toBe(403)
    h.auth = OWNER
    expect((await put({ agentModel: 'gpt-5' }, 'https://evil.example')).status).toBe(403)
    expect((await put({ agentModel: '' })).status).toBe(400)
    expect((await put({})).status).toBe(400)
    expect(h.update).not.toHaveBeenCalled()
  })

  test('Agent in the Loop needs agent:loop and its switch', async () => {
    vi.stubEnv('AGENT_IN_THE_LOOP_ENABLED', 'true')
    h.auth = auth({ level: 'owner' }, ['agent:chat'])
    expect((await put({ agentModel: 'loop/mcp' })).status).toBe(403)
    h.auth = OWNER
    expect((await put({ agentModel: 'loop/mcp' })).status).toBe(200)
    expect(h.update.mock.calls[0][0].data).toEqual({ agentModel: 'loop/mcp' })
  })

  test('a body that is not JSON is refused', async () => {
    const res = await setChatModel(
      new NextRequest('http://redamon.local:3000/api/conversations/by-session/s1/model', {
        method: 'PUT', headers: { host: 'redamon.local:3000', 'content-type': 'text/plain' }, body: 'gpt-5',
      }),
      { params: Promise.resolve({ sessionId: 's1' }) },
    )
    expect(res.status).toBe(415)
    expect(h.update).not.toHaveBeenCalled()
  })
})
