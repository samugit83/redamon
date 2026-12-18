/**
 * /api/projects/[id] for the agent's turn settings: `?sessionId=` names the chat, and the answer
 * carries that chat's own model (`chatAgentModel`), which the agent runs instead of
 * agentOpenaiModel. Only a chat of THIS project answers, only to the agent's internal key, and a
 * read without `sessionId` is the read it always was.
 *
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, vi } from 'vitest'
import { NextRequest } from 'next/server'

const mockProject = vi.fn()
const mockChat = vi.fn()
let internal = false

vi.mock('@/lib/prisma', () => ({
  default: {
    project: { findUnique: (...a: unknown[]) => mockProject(...a) },
    conversation: { findFirst: (...a: unknown[]) => mockChat(...a) },
    userSettings: { findUnique: async () => ({ mcpServers: [] }) },
  },
}))
vi.mock('@/lib/userSkillAgentPayload', () => ({ userSkillsForAgent: async () => [] }))
vi.mock('@/lib/session', () => ({ isInternalRequest: () => internal, isScannerRequest: () => false }))
vi.mock('@/lib/authz/guards', () => import('@/lib/authz/__testing__/routeGuardDoubles').then(m => m.overEffectiveUser()))
vi.mock('@/lib/access', async () => {
  const actual = await vi.importActual<typeof import('@/lib/access')>('@/lib/access')
  return {
    ...actual,
    requireEffectiveUser: async () => ({ userId: 'owner', isAdmin: false }),
    requireProjectAccess: async () => ({ project: { id: 'p1', userId: 'owner' } }),
  }
})

import { GET } from './route'

const PROJECT = {
  id: 'p1', userId: 'owner', name: 'p', ipMode: false, domainBatchMode: false, targetDomain: 'acme.test',
  subdomainList: [], targetIps: [], agentOpenaiModel: 'claude-opus-4-6',
}

function get(query: string) {
  return GET(new NextRequest(`http://localhost/api/projects/p1${query}`), { params: Promise.resolve({ id: 'p1' }) })
}

beforeEach(() => {
  vi.clearAllMocks()
  internal = true
  mockProject.mockImplementation(async () => ({ ...PROJECT }))
  mockChat.mockResolvedValue({ agentModel: 'loop/mcp' })
})

describe("the agent's settings read for a chat turn", () => {
  test("names the chat: its own model rides beside the project's", async () => {
    const body = await (await get('?includeSkillContent=true&includeSkillOverrides=true&sessionId=s-1')).json()
    expect(body.chatAgentModel).toBe('loop/mcp')
    expect(body.agentOpenaiModel).toBe('claude-opus-4-6')
    expect(mockChat).toHaveBeenCalledWith({ where: { sessionId: 's-1', projectId: 'p1' }, select: { agentModel: true } })
  })

  test("a chat of another project, or none: null, so the agent keeps the project's model", async () => {
    mockChat.mockResolvedValue(null)
    const body = await (await get('?includeSkillContent=true&sessionId=s-elsewhere')).json()
    expect(body.chatAgentModel).toBeNull()
  })

  test('a session id the ticket rule refuses is never looked up', async () => {
    const body = await (await get(`?includeSkillContent=true&sessionId=${encodeURIComponent('s\n1')}`)).json()
    expect(body.chatAgentModel).toBeNull()
    expect(mockChat).not.toHaveBeenCalled()
  })

  test('without sessionId the read is the one it always was', async () => {
    const body = await (await get('?includeSkillContent=true')).json()
    expect(body).not.toHaveProperty('chatAgentModel')
    expect(mockChat).not.toHaveBeenCalled()
  })

  test('a browser caller never gets it, whatever it asks', async () => {
    internal = false
    const body = await (await get('?sessionId=s-1')).json()
    expect(body).not.toHaveProperty('chatAgentModel')
    expect(mockChat).not.toHaveBeenCalled()
  })
})
