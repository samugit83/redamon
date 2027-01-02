/**
 * The drawer prompt for recon's SSRF leads names only properties and values the
 * scan writes: a prompt naming one no node carries would query nothing.
 *
 * Run: npx vitest run src/app/graph/components/AIAssistantDrawer/suggestionData.injectionPoint.test.ts
 */
import { describe, test, expect } from 'vitest'
import { EXPLOITATION_GROUPS } from './suggestionData'

const WRITTEN = new Set(['injection_point_scan', 'injection_class', 'needs_agent_confirmation'])

describe('injection point drawer prompt', () => {
  test('sits with the web attacks and names what the graph holds', () => {
    const group = EXPLOITATION_GROUPS.find(g => g.id === 'web_attacks')!
    const found = group.items.flatMap(i => i.suggestions).find(s => s.label === 'Prove the SSRF leads recon found')
    expect(found).toBeTruthy()
    for (const word of found!.prompt.match(/\b[a-z]+(?:_[a-z]+)+\b/g) ?? []) expect(WRITTEN.has(word), word).toBe(true)
    expect(found!.prompt).toMatch(/exact finding id/)
    expect(found!.prompt).toMatch(/not proven/)
  })
})
