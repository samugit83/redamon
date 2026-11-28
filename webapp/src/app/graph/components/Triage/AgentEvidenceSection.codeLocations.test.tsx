/**
 * The agent-evidence block on a white-box finding: its root cause in code and what it rests
 * on. A black-box finding shows neither (no heading, no basis line).
 *
 * Run: npx vitest run src/app/graph/components/Triage/AgentEvidenceSection.codeLocations.test.tsx --no-file-parallelism
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ href, children, ...rest }: React.AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) =>
    <a href={href} {...rest}>{children}</a>,
}))

import { AgentEvidenceBody } from './AgentEvidenceSection'
import { agentEvidenceFromGraph, readAgentEvidence } from '@/lib/triage/agentEvidence'

afterEach(() => cleanup())

describe('AgentEvidenceBody, white-box', () => {
  test('lists each verified place with its role and symbol, and the basis', () => {
    const e = readAgentEvidence({ observations: 1, code_locations: ['app/db.py:21 (sink search)', 'app/routes.py:18-20'],
      evidence_basis: 'both', sessions: [] })!
    render(<AgentEvidenceBody evidence={e} projectId="p1" />)
    const block = screen.getByTestId('agent-code-locations')
    expect(block.textContent).toContain('Root cause in code')
    expect(block.textContent).toContain('app/db.py:21')
    expect(block.textContent).toContain('sink · search')
    expect(block.textContent).toContain('app/routes.py:18-20')
    expect(screen.getByTestId('agent-evidence-basis').textContent).toMatch(/source code shows where/)
  })

  test('a code-only finding says it was never tested live', () => {
    const e = agentEvidenceFromGraph({ id: 'v', type: 'Vulnerability',
      properties: { source: 'agent', agent_evidence_basis: 'code', agent_code_locations: ['a.py:3'] } }, null)
    expect(e.codeLocations).toEqual(['a.py:3'])
    render(<AgentEvidenceBody evidence={e} projectId="p1" />)
    expect(screen.getByTestId('agent-evidence-basis').textContent).toMatch(/never tested live/)
  })

  test('a black-box finding shows neither', () => {
    const e = readAgentEvidence({ observations: 2, sessions: [] })!
    expect(e.codeLocations).toEqual([])
    expect(e.evidenceBasis).toBeNull()
    render(<AgentEvidenceBody evidence={e} projectId="p1" />)
    expect(screen.queryByTestId('agent-code-locations')).toBeNull()
    expect(screen.queryByTestId('agent-evidence-basis')).toBeNull()
  })

  test('a file name is rendered as text', () => {
    const e = readAgentEvidence({ code_locations: ['<img src=x onerror=alert(1)>.py:1'], sessions: [] })!
    const { container } = render(<AgentEvidenceBody evidence={e} projectId="p1" />)
    expect(container.querySelector('img')).toBeNull()
  })
})
