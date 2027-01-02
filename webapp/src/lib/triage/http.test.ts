/**
 * The Priority Board's query-string filters: each is checked against its own
 * list and an unknown value is a 400, never ignored, because an ignored filter
 * returns the whole board under a heading that says it is filtered.
 *
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { NextResponse } from 'next/server'
import { parseBoardFilters } from './http'
import { DECIDED_BY, FOUND_BY, PROOF, REVIEW_CURRENT, REVIEWED_VIA } from './actions'

const parse = (query: string) => parseBoardFilters(new URLSearchParams(query))

describe('parseBoardFilters', () => {
  test('Found by takes the agent or the scanners', () => {
    expect(FOUND_BY).toEqual(['agent', 'scanners'])
    expect(parse('foundBy=agent')).toEqual({ foundBy: 'agent' })
    expect(parse('foundBy=scanners')).toEqual({ foundBy: 'scanners' })
  })

  test.each(['everyone', 'Agent', 'scanner', 'agent,scanners'])('Found by %j is a 400 naming the choices', async (value) => {
    const res = parse(`foundBy=${encodeURIComponent(value)}`)
    expect(res).toBeInstanceOf(NextResponse)
    const answer = res as NextResponse
    expect(answer.status).toBe(400)
    expect(await answer.json()).toEqual({ error: 'foundBy must be one of agent, scanners' })
  })

  test('an empty or absent value is no filter', () => {
    expect(parse('foundBy=')).toEqual({})
    expect(parse('')).toEqual({})
  })

  test('Proof takes the agent only', async () => {
    expect(parse('proof=agent')).toEqual({ proof: 'agent' })
    const res = parse('proof=scanners') as NextResponse
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'proof must be one of agent' })
  })

  test('it combines with the other filters', () => {
    expect(parse('decidedBy=person&reviewedVia=mcp&reviewCurrent=stale&foundBy=agent')).toEqual({
      decidedBy: 'person', reviewedVia: 'mcp', reviewCurrent: 'stale', foundBy: 'agent',
    })
  })

  test("every list is the agent route's and the mixin's, so no layer refuses what another sends", () => {
    const api = readFileSync(resolve(__dirname, '../../../../agentic/api.py'), 'utf8')
    const mixin = readFileSync(resolve(__dirname, '../../../../graph_db/mixins/recon/triage_mixin.py'), 'utf8')
    const block = api.match(/^_TRIAGE_FILTERS = \{([\s\S]*?)^\}/m)?.[1] ?? ''
    const routeList = (name: string) =>
      [...(block.match(new RegExp(`"${name}": \\(([^)]*)\\)`))?.[1] ?? '').matchAll(/"([^"]+)"/g)].map(m => m[1])
    const mixinList = (name: string) =>
      [...(mixin.match(new RegExp(`^${name} = \\(([^)]*)\\)`, 'm'))?.[1] ?? '').matchAll(/"([^"]+)"/g)].map(m => m[1])
    for (const [ts, route, valid] of [
      [DECIDED_BY, 'decided_by', 'VALID_DECIDED_BY'],
      [REVIEWED_VIA, 'reviewed_via', 'VALID_REVIEWED_VIA'],
      [REVIEW_CURRENT, 'review_current', 'VALID_REVIEW_STATE'],
      [FOUND_BY, 'found_by', 'VALID_FOUND_BY'],
      [PROOF, 'proof', 'VALID_PROOF'],
    ] as const) {
      expect(routeList(route), route).toEqual([...ts])
      expect(mixinList(valid), valid).toEqual([...ts])
    }
  })
})
