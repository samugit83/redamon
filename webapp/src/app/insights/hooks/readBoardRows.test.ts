/** @vitest-environment node */
/**
 * Insights' read of the Priority Board rows. The board answers its first 2,000 rows in board order,
 * where a finding no run has scored sits after every ranked one, so on a large project a person's
 * Real on such a finding never came back: the Reportable card counted it and no list showed it.
 * Past the cap the read adds every row a person decided and every row the agent proved; under it, it
 * sends one request as before.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import type { TriageFinding } from '@/lib/triage/layers'
import { ApiError } from '@/lib/apiError'
import { readBoardRows } from './useInsights'

const row = (id: string, over: Partial<TriageFinding> = {}): TriageFinding => ({
  id, label: 'Vulnerability', name: id, severity: 'high', source: 'nuclei', section: 0,
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null, ...over,
} as TriageFinding)

function stub(answers: Record<string, { status?: number; body: unknown }>) {
  const fetchMock = vi.fn(async (input: string) => {
    const url = new URL(String(input), 'http://redamon.test')
    const key = url.searchParams.get('decidedBy') ?? (url.searchParams.has('proof') ? 'proven' : 'board')
    const a = answers[key]
    if (!a) throw new Error(`unexpected read ${url.search}`)
    return new Response(JSON.stringify(a.body), { status: a.status ?? 200 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

const params = (call: unknown[]) => new URL(String(call[0]), 'http://redamon.test').searchParams

afterEach(() => { vi.unstubAllGlobals() })

describe('readBoardRows', () => {
  test('a board the first read holds whole is read once, without the person filter', async () => {
    const fetchMock = stub({ board: { body: { findings: [row('a'), row('b')], total: 2, latestRunId: 'run-1' } } })
    const answer = await readBoardRows('p1')
    expect(answer.findings.map(f => f.id)).toEqual(['a', 'b'])
    expect(answer.latestRunId).toBe('run-1')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const q = params(fetchMock.mock.calls[0])
    expect(q.get('projectId')).toBe('p1')
    expect(q.get('facets')).toBe('0')
    expect(q.has('decidedBy')).toBe(false)
    expect(q.has('proof')).toBe(false)
  })

  test("past the cap, a person's Real and the agent's proof on never-scored findings are added after the first rows", async () => {
    const real = row('agent-real', { section: 1, source: 'agent', triage_status: 'confirmed', triage_source: 'human',
      triage_decided_by: 'person' })
    const ranked = row('ranked-real', { triage_status: 'confirmed', triage_source: 'human', triage_decided_by: 'person' })
    const fetchMock = stub({
      board: { body: { findings: [ranked, row('t3')], total: 5, latestRunId: 'run-1' } },
      person: { body: { findings: [ranked, real], total: 2, latestRunId: 'run-1' } },
      proven: { body: { findings: [real, row('lead-proven', { section: 1, agent_proof: true })], total: 2, latestRunId: 'run-1' } },
    })
    const answer = await readBoardRows('p1')
    expect(answer.findings.map(f => f.id)).toEqual(['ranked-real', 't3', 'agent-real', 'lead-proven'])
    // The total stays the whole board's, so the worklist can still say it did not load every row.
    expect(answer.total).toBe(5)
    expect(fetchMock).toHaveBeenCalledTimes(3)
    const [q, proof] = [params(fetchMock.mock.calls[1]), params(fetchMock.mock.calls[2])]
    expect([q.get('decidedBy'), q.get('proof')]).toEqual(['person', null])
    expect([proof.get('decidedBy'), proof.get('proof')]).toEqual([null, 'agent'])
    for (const p of [q, proof]) expect([p.get('projectId'), p.get('facets')]).toEqual(['p1', '0'])
  })

  test.each(['person', 'proven'])('a failed %s read fails the read rather than show the capped rows as all of them', async (failed) => {
    const ok = { body: { findings: [], total: 0, latestRunId: null } }
    stub({
      board: { body: { findings: [row('a')], total: 3, latestRunId: null } },
      person: ok, proven: ok,
      [failed]: { status: 502, body: { error: 'The findings could not be read.' } },
    })
    await expect(readBoardRows('p1')).rejects.toBeInstanceOf(ApiError)
  })
})
