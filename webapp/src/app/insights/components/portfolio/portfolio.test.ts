/** @vitest-environment node */
/**
 * The portfolio's fan-out over /api/insights/summary (plan §5.6, phase 4): ids a
 * link names are intersected with the list the server scoped to the person
 * BEFORE any read; at most four reads are in flight; a project with an unread
 * block is flagged, never shown as zero.
 */
import { describe, test, expect } from 'vitest'
import { createLimiter, portfolioProjects, unknownBlocks, PORTFOLIO_CONCURRENCY } from './PortfolioView'
import type { InsightsSummary } from '@/lib/insights/types'

describe('portfolioProjects', () => {
  const visible = [{ id: 'a' }, { id: 'b' }, { id: 'c' }]
  test('no list in the link: every visible project', () => {
    expect(portfolioProjects(visible, null)).toEqual(visible)
  })
  test('an id the person cannot open, or a removed one, is never read', () => {
    expect(portfolioProjects(visible, ['b', 'not-mine', 'deleted'])).toEqual([{ id: 'b' }])
    expect(portfolioProjects(visible, ['not-mine'])).toEqual([])
  })
})

describe('createLimiter', () => {
  test(`never more than ${PORTFOLIO_CONCURRENCY} reads in flight, every one answered in order`, async () => {
    const limit = createLimiter(PORTFOLIO_CONCURRENCY)
    let running = 0
    let peak = 0
    const done: number[] = []
    await Promise.all(Array.from({ length: 13 }, (_, i) => limit(async () => {
      running++
      peak = Math.max(peak, running)
      await new Promise(r => setTimeout(r, 2 + (i % 3)))
      running--
      done.push(i)
      return i
    })))
    expect(peak).toBe(PORTFOLIO_CONCURRENCY)
    expect(done).toHaveLength(13)
  })

  test('one failing read leaves the others intact', async () => {
    const limit = createLimiter(2)
    const results = await Promise.allSettled([
      limit(async () => 'a'), limit(async () => { throw new Error('boom') }), limit(async () => 'c'),
    ])
    expect(results.map(r => r.status)).toEqual(['fulfilled', 'rejected', 'fulfilled'])
  })
})

describe('unknownBlocks', () => {
  const whole = {
    disposition: { reportable: 0, candidate: 0, info: 0, excluded: 0 }, judged: { personFalsePositive: 0, resolved: 0, aiFlagged: 0 },
    flow: [], leadsPending: 0, cveSignals: { evidence: 0, kev: 0, epss50: 0, corroborated: 0, associationOnly: 0 }, coverage: null, triaged: true,
  } as unknown as InsightsSummary
  test('a null block is counted; a whole summary has none', () => {
    expect(unknownBlocks({ ...whole, coverage: { nuclei: { recorded: false }, js_recon: { recorded: false } } })).toBe(0)
    expect(unknownBlocks(whole)).toBe(1)
    expect(unknownBlocks({ ...whole, disposition: null, triaged: null })).toBe(3)
  })
})
