import { describe, test, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { agentCandidateConfirmedOrNA } from '@/lib/graphMute'

/**
 * injection_point_scan writes leads for the agent and, under the same source,
 * the redirects and error pages recon proves itself. Reports and Insights leave
 * out a lead nobody proved and keep the rest. That every deliverable read uses
 * the shared predicate is pinned in routeExposureCandidateExclusion.test.ts.
 */

const ROOT = join(__dirname, '../../..')

describe('injection_point_scan on deliverable surfaces', () => {
  test('the predicate covers the source, and asks for the flag and the proof', () => {
    const p = agentCandidateConfirmedOrNA('v')
    expect(p).toContain("'injection_point_scan'")
    expect(p).toContain('needs_agent_confirmation')
    expect(p).toContain(':CONFIRMS')
  })

  test('the report labels the source before the DAST branch', () => {
    const report = readFileSync(join(ROOT, 'src/lib/report/reportData.ts'), 'utf8')
    const label = report.indexOf("WHEN v.source = 'injection_point_scan' THEN 'Injection Point'")
    expect(label).toBeGreaterThan(-1)
    expect(label).toBeLessThan(report.indexOf("WHEN ep IS NOT NULL THEN 'DAST'"))
  })
})
