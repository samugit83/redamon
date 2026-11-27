/**
 * POST /api/internal/logs/lookup: which of these agent sessions still have a conversation, and in
 * which project, and which of these projects still exist (LOGS_MANAGEMENT §7.1). The orchestrator's
 * log service asks it for the migration of the old agent logs, the orphan sweep and the gone-projects
 * sweep, all of which move or delete files on the answer.
 *
 * Body `{sessionIds?: string[], projectIds?: string[]}`, each at most 500 strings of 1-200
 * characters. Answer `{sessions: {sessionId: projectId}, projects: {projectId: boolean}}`:
 * `sessions` names only the sessions that have a Conversation row, `projects` every project asked.
 *
 * It reveals project ids and which project a session belongs to, so only the internal key gets in,
 * never the scanner key a scan container holds (isInternalRequest checks the master key alone).
 */
import { NextRequest, NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { isInternalRequest } from '@/lib/session'
import { internalError } from '@/lib/routeErrors'

export const runtime = 'nodejs'

const MAX_IDS = 500
const MAX_ID_LENGTH = 200
// An unknown key is refused rather than ignored: a misspelt `sessionIds` would otherwise answer that
// no session has a conversation, and the sweep would move every folder it asked about.
const KEYS: ReadonlySet<string> = new Set(['sessionIds', 'projectIds'])

interface Lookup {
  sessionIds: string[]
  projectIds: string[]
}

function ids(value: unknown): string[] | null {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > MAX_IDS) return null
  if (!value.every((v) => typeof v === 'string' && v.length >= 1 && v.length <= MAX_ID_LENGTH)) return null
  return [...new Set(value as string[])]
}

function parse(body: unknown): Lookup | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null
  const b = body as Record<string, unknown>
  if (Object.keys(b).some((k) => !KEYS.has(k))) return null
  const sessionIds = ids(b.sessionIds)
  const projectIds = ids(b.projectIds)
  return sessionIds && projectIds ? { sessionIds, projectIds } : null
}

export async function POST(request: NextRequest) {
  if (!isInternalRequest(request)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }
  try {
    const lookup = parse(await request.json().catch(() => null))
    if (!lookup) {
      return NextResponse.json({ error: 'Not a log owner lookup', code: 'invalid_lookup' }, { status: 400 })
    }
    const [conversations, projects] = await Promise.all([
      lookup.sessionIds.length
        ? prisma.conversation.findMany({
          where: { sessionId: { in: lookup.sessionIds } },
          select: { sessionId: true, projectId: true },
        })
        : [],
      lookup.projectIds.length
        ? prisma.project.findMany({ where: { id: { in: lookup.projectIds } }, select: { id: true } })
        : [],
    ])
    const existing = new Set(projects.map((p) => p.id))
    // fromEntries, never assignment: an id such as `__proto__` stays a key of the answer.
    return NextResponse.json({
      sessions: Object.fromEntries(conversations.map((c) => [c.sessionId, c.projectId])),
      projects: Object.fromEntries(lookup.projectIds.map((id) => [id, existing.has(id)])),
    })
  } catch (error) {
    return internalError(error, 'Could not look up the owners of the logs')
  }
}
