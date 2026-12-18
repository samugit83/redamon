/**
 * Who may pick a chat's own agent model (chatModelPickRefusal), the rule the chat create and the
 * chat model change share: same-origin JSON, a model id, Manage on the project (the run spends the
 * owner's providers), and `agent:loop` with its switch for Agent in the Loop.
 *
 * Run: npx vitest run --no-file-parallelism src/lib/authz/chatModelPick.test.ts
 *
 * @vitest-environment node
 */
import { afterEach, describe, expect, test, vi } from 'vitest'
import { NextRequest } from 'next/server'
import { chatModelPickRefusal } from './chatModelPick'
import type { PermissionContext } from './guards'
import type { ProjectAccess } from './projectAccess'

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
const MANAGER = auth({ level: 'write', toggles: { rawData: false, useAgent: true, manage: true } })
const WRITER = auth({ level: 'write', toggles: { rawData: false, useAgent: true, manage: false } })

function req(origin?: string): NextRequest {
  const headers: Record<string, string> = { host: 'redamon.local:3000', 'content-type': 'application/json' }
  if (origin) headers.origin = origin
  return new NextRequest('http://redamon.local:3000/api/conversations/by-session/s1/model', { method: 'PUT', headers })
}

afterEach(() => {
  vi.unstubAllEnvs()
})

describe('chatModelPickRefusal', () => {
  test('the owner picks any provider model for their chat', () => {
    expect(chatModelPickRefusal(req('http://redamon.local:3000'), OWNER, 'gpt-5')).toBeNull()
    expect(chatModelPickRefusal(req(), OWNER, 'custom/abc123')).toBeNull()
  })

  test('a collaborator with Manage may pick; Read + Write without Manage is refused at level M', async () => {
    expect(chatModelPickRefusal(req(), MANAGER, 'claude-opus-4-6')).toBeNull()
    const refused = chatModelPickRefusal(req(), WRITER, 'claude-opus-4-6')
    expect(refused?.status).toBe(403)
    expect(await refused!.json()).toMatchObject({ code: 'forbidden', level: 'M' })
  })

  test('a page on another site is refused before anything else', async () => {
    const refused = chatModelPickRefusal(req('https://evil.example'), OWNER, 'gpt-5')
    expect(refused?.status).toBe(403)
    expect(await refused!.json()).toMatchObject({ code: 'cross_origin' })
  })

  test.each([
    ['nothing', undefined],
    ['a number', 42],
    ['blank', '   '],
    ['too long', 'm'.repeat(201)],
    ['a newline', 'gpt-5\nsystem'],
    ['a line separator', 'gpt-5 x'],
  ])('%s is not a model id: 400 naming the field', async (_what, value) => {
    const refused = chatModelPickRefusal(req(), OWNER, value)
    expect(refused?.status).toBe(400)
    expect(await refused!.json()).toMatchObject({ code: 'invalid_field', field: 'agentModel' })
  })

  test('Agent in the Loop with its switch off is refused, whoever asks', async () => {
    vi.stubEnv('AGENT_IN_THE_LOOP_ENABLED', 'false')
    const refused = chatModelPickRefusal(req(), OWNER, 'loop/mcp')
    expect(refused?.status).toBe(400)
    expect((await refused!.json()).error).toMatch(/turned off/)
  })

  test('Agent in the Loop with its switch on needs agent:loop', async () => {
    vi.stubEnv('AGENT_IN_THE_LOOP_ENABLED', 'true')
    expect(chatModelPickRefusal(req(), OWNER, 'loop/mcp')).toBeNull()
    const refused = chatModelPickRefusal(req(), auth({ level: 'owner' }, ['agent:chat']), 'loop/mcp')
    expect(refused?.status).toBe(403)
    expect(await refused!.json()).toMatchObject({ code: 'forbidden', permission: 'agent:loop' })
  })
})
