import { NextResponse } from 'next/server'
import { orchestratorFetch } from '@/lib/orchestrator'
import { upstreamErrorResponse, upstreamFailureResponse } from '@/lib/routeErrors'
import { requireSession } from '@/lib/session'

const RECON_ORCHESTRATOR_URL = process.env.RECON_ORCHESTRATOR_URL || 'http://localhost:8010'

/**
 * How long one good orchestrator answer serves every caller. Each signed-in tab polls this route
 * and the numbers are the host's, the same for everyone; the orchestrator's CPU percent is also
 * "since the previous call", so N callers each got a noisier slice of it.
 */
const STATS_REUSE_MS = 2_000

interface Answer {
  status: number
  body: unknown
}

let fresh: { at: number; answer: Answer } | null = null
let inflight: Promise<Answer> | null = null

async function answerOf(res: NextResponse): Promise<Answer> {
  return { status: res.status, body: await res.json() }
}

async function readOrchestrator(): Promise<Answer> {
  try {
    const response = await orchestratorFetch(`${RECON_ORCHESTRATOR_URL}/system/stats`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      cache: 'no-store',
    })
    if (!response.ok) {
      return answerOf(await upstreamErrorResponse('orchestrator', response, 'Failed to fetch system stats', { status: 503 }))
    }
    return { status: 200, body: await response.json() }
  } catch (error) {
    return answerOf(upstreamFailureResponse('orchestrator', error, 'Failed to connect to backend services'))
  }
}

/**
 * One read at a time, shared by every request that arrives while it runs. Only a good answer is
 * kept, so a recovered orchestrator shows at the next poll.
 */
function sharedRead(): Promise<Answer> {
  if (fresh && Date.now() - fresh.at < STATS_REUSE_MS) return Promise.resolve(fresh.answer)
  inflight ??= readOrchestrator()
    .then((answer) => {
      if (answer.status === 200) fresh = { at: Date.now(), answer }
      return answer
    })
    .finally(() => {
      inflight = null
    })
  return inflight
}

// Memory governor (Part 5): proxy the orchestrator's live memory/CPU stats for the footer's
// meters. Read-only, no secrets. The session is checked on every request, never cached.
export async function GET() {
  const session = await requireSession()
  if (session instanceof NextResponse) return session
  const { status, body } = await sharedRead()
  return NextResponse.json(body, { status })
}
