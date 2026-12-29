/**
 * Whether a Core plugin's feature may start new work, on the cases tests/test_core_hooks_features.py
 * replays from Python's side.
 *
 * @vitest-environment node
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { coreFeatureAvailable } from '@/lib/coreHooks/features'
import type { CoreRecord } from './entries'
import { setCoreFeatureSourcesForTests } from './featureCheck'

interface Case {
  name: string
  feature: string
  record: CoreRecord | null
  refusedHere: string[]
  agent: unknown
  orchestrator: unknown
  available: boolean
}

const { cases } = JSON.parse(
  readFileSync(join(__dirname, '../../../../tests/fixtures/core_features/cases.json'), 'utf8')) as { cases: Case[] }
const [inStep] = cases

function use({ record, refusedHere, agent, orchestrator }: Case) {
  const report = vi.fn(async (service: 'agent' | 'orchestrator') => {
    const answer = service === 'agent' ? agent : orchestrator
    if (answer === null) throw new Error('unreachable')
    return answer
  })
  setCoreFeatureSourcesForTests({ record, refusedHere, report })
  return report
}

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(() => {
  setCoreFeatureSourcesForTests(null)
  vi.unstubAllEnvs()
  vi.unstubAllGlobals()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('coreFeatureAvailable', () => {
  it.each(cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    use(c)
    expect(await coreFeatureAvailable(c.feature)).toBe(c.available)
  })

  it('is no for this edition, which has no plugin, and asks nobody', async () => {
    const fetched = vi.fn()
    vi.stubGlobal('fetch', fetched)
    expect(await coreFeatureAvailable('example_feature')).toBe(false)
    expect(fetched).not.toHaveBeenCalled()
  })

  it('asks each service again only after 30 seconds, a failed one included', async () => {
    vi.useFakeTimers()
    const report = use({ ...inStep, agent: null })
    await coreFeatureAvailable('example_feature')
    await coreFeatureAvailable('example_feature')
    expect(report).toHaveBeenCalledTimes(2)
    vi.advanceTimersByTime(30_001)
    await coreFeatureAvailable('example_feature')
    expect(report).toHaveBeenCalledTimes(4)
  })

  it('is no when the access can not be read', async () => {
    use(inStep)
    setCoreFeatureSourcesForTests({
      record: inStep.record,
      report: async (s) => (s === 'agent' ? inStep.agent : inStep.orchestrator),
      access: async () => { throw new Error('database down') },
    })
    expect(await coreFeatureAvailable('example_feature')).toBe(false)
  })

  it('reads the two services with their own keys, and an error answer is no', async () => {
    vi.stubEnv('INTERNAL_API_KEY', 'agent-key')
    vi.stubEnv('ORCHESTRATOR_API_KEY', 'orchestrator-key')
    vi.stubEnv('RECON_ORCHESTRATOR_URL', 'http://orchestrator.test:8010')
    vi.stubEnv('AGENT_API_URL', 'http://agent.test:8080')
    let agentStatus = 200
    const fetched = vi.fn<(url: string | URL, init?: RequestInit) => Promise<Response>>(async (url) =>
      String(url).startsWith('http://agent.test')
        ? Response.json(inStep.agent, { status: agentStatus })
        : Response.json(inStep.orchestrator))
    vi.stubGlobal('fetch', fetched)
    setCoreFeatureSourcesForTests({ record: inStep.record })
    expect(await coreFeatureAvailable('example_feature')).toBe(true)
    const sent = Object.fromEntries(fetched.mock.calls.map(([url, init]) => [String(url), init?.headers]))
    expect(sent['http://agent.test:8080/core-hooks/status']).toMatchObject({ 'x-internal-key': 'agent-key' })
    expect(sent['http://orchestrator.test:8010/core-hooks/status']).toMatchObject({ 'X-Orchestrator-Key': 'orchestrator-key' })

    agentStatus = 503
    setCoreFeatureSourcesForTests({ record: inStep.record })
    expect(await coreFeatureAvailable('example_feature')).toBe(false)
  })

  it('has a test seam that production refuses', () => {
    vi.stubEnv('NODE_ENV', 'production')
    expect(() => setCoreFeatureSourcesForTests({ record: inStep.record })).toThrow('only for tests')
    vi.unstubAllEnvs()
  })
})
