/**
 * CypherFix marks a fix item for the RedAmon agent's own findings
 * "Agent-verified": triage groups them under `agent:` keys
 * (agentic/cypherfix_triage/grouping.py). A scanner's item, or one from before
 * group keys existed, carries no badge.
 *
 * Run: npx vitest run src/app/graph/components/CypherFixTab/agentVerified.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, within } from '@testing-library/react'
import { isAgentVerified, type Remediation } from '@/lib/cypherfix-types'

vi.mock('@/components/triage/TriageRunButton', () => ({ TriageRunButton: () => null }))
vi.mock('./RemediationDetail/CodeFixButton', () => ({ CodeFixButton: () => null }))

import { RemediationDashboard } from './RemediationDashboard/RemediationDashboard'
import { RemediationDetail } from './RemediationDetail/RemediationDetail'

function remediation(over: Partial<Remediation>): Remediation {
  return {
    id: 'r1', projectId: 'p1', title: 'Fix', description: '', severity: 'high', priority: 1,
    category: 'vulnerability', remediationType: 'code_fix', affectedAssets: [], affectedAssetCount: 0,
    cvssScore: null, cveIds: [], cweIds: [], capecIds: [], evidence: '', attackChainPath: '',
    exploitAvailable: false, cisaKev: false, solution: '', fixComplexity: 'medium',
    estimatedFiles: 0, targetRepo: '', targetBranch: 'main', fixBranch: '', prUrl: '',
    prStatus: 'none', status: 'pending', agentSessionId: '', agentNotes: '', fileChanges: [],
    createdAt: '', updatedAt: '', ...over,
  }
}

afterEach(cleanup)

describe('isAgentVerified', () => {
  test('an agent: group key only', () => {
    expect(isAgentVerified({ groupKey: 'agent:sqli:/orders/:id:id' })).toBe(true)
    expect(isAgentVerified({ groupKey: 'cve:CVE-2099-0001' })).toBe(false)
    expect(isAgentVerified({ groupKey: null })).toBe(false)
    expect(isAgentVerified({})).toBe(false)
  })
})

describe('the badge', () => {
  const noop = () => {}

  test('the dashboard marks the agent\'s item and no other', () => {
    render(
      <RemediationDashboard
        remediations={[
          remediation({ id: 'a', title: 'Parameterise the orders query', groupKey: 'agent:sqli:/orders/:id:id' }),
          remediation({ id: 'b', title: 'Upgrade example-lib', groupKey: 'cve:CVE-2099-0001' }),
          remediation({ id: 'c', title: 'An item from before group keys' }),
        ]}
        isLoading={false} error={null} onSeverityFilterChange={noop} onStatusFilterChange={noop}
        onSelectRemediation={noop} onDismiss={noop} onDelete={noop} onRefresh={noop} onStartTriage={noop}
        projectId="p1" userId="u1"
      />,
    )
    expect(screen.getAllByText('Agent-verified')).toHaveLength(1)
    const row = screen.getByText('Parameterise the orders query').closest('tr')!
    expect(within(row).getByText('Agent-verified')).toBeInTheDocument()
  })

  test('the detail view marks it beside the severity', () => {
    render(
      <RemediationDetail remediation={remediation({ groupKey: 'agent:idor:/orders/:id:' })} projectId="p1" userId="u1"
        onBack={noop} onDismiss={noop} onDelete={noop} onRefresh={noop} onStartCodeFix={noop} />,
    )
    expect(screen.getByText('Agent-verified')).toBeInTheDocument()
  })
})
