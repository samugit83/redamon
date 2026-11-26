/**
 * The Start CodeFix gate and the type badge read triage's names (CypherFix bug 1).
 *
 * Triage files every package finding as `dependency_upgrade`; the gate used to
 * allow only `dependency_update`, so those items said "requires manual
 * intervention" and offered no way to start CodeFix.
 *
 * Run: npx vitest run src/app/graph/components/CypherFixTab/RemediationDetail/CodeFixButton.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import type { Remediation } from '@/lib/cypherfix-types'
import { CodeFixButton } from './CodeFixButton'
import { RemediationTypeIcon } from '../RemediationDashboard/RemediationTypeIcon'

vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))

function remediation(over: Partial<Remediation>): Remediation {
  return {
    id: 'r1', projectId: 'p1', title: 'Fix', description: '', severity: 'high', priority: 1,
    category: 'dependency', remediationType: 'code_fix', affectedAssets: [], affectedAssetCount: 0,
    cvssScore: null, cveIds: [], cweIds: [], capecIds: [], evidence: '', attackChainPath: '',
    exploitAvailable: false, cisaKev: false, solution: '', fixComplexity: 'medium',
    estimatedFiles: 0, targetRepo: '', targetBranch: 'main', fixBranch: '', prUrl: '',
    prStatus: 'none', status: 'pending', agentSessionId: '', agentNotes: '', fileChanges: [],
    createdAt: '', updatedAt: '', ...over,
  }
}

afterEach(cleanup)

describe('Start CodeFix', () => {
  test.each(['dependency_upgrade', 'dependency_update', 'code_fix', 'config_change'])(
    'a %s item offers it', (type) => {
      render(<CodeFixButton remediation={remediation({ remediationType: type })} onStartCodeFix={vi.fn()} />)
      expect(screen.getByRole('button', { name: /Start CodeFix Agent/ })).toBeEnabled()
      expect(screen.queryByText(/requires manual intervention/)).toBeNull()
    })

  test.each([
    ['manual_review', 'Manual Review'],
    ['secret_rotation', 'Manual Review'],
    ['infrastructure', 'Infrastructure'],
    ['something_new', 'Other'],
  ])('a %s item needs a person, and says so by its label', (type, label) => {
    render(<CodeFixButton remediation={remediation({ remediationType: type })} onStartCodeFix={vi.fn()} />)
    expect(screen.queryByRole('button', { name: /Start CodeFix Agent/ })).toBeNull()
    expect(screen.getByText(`This remediation type (${label}) requires manual intervention.`)).toBeInTheDocument()
  })
})

describe('the type badge', () => {
  test.each([
    ['dependency_upgrade', 'Dependency Upgrade'],
    ['dependency_update', 'Dependency Upgrade'],
    ['manual_review', 'Manual Review'],
    ['secret_rotation', 'Manual Review'],
    ['delete_the_internet', 'Other'],
  ])('%s shows %s', (type, label) => {
    render(<RemediationTypeIcon type={type} />)
    expect(screen.getByText(label)).toBeInTheDocument()
  })

  test('an unknown type does not wear the Code icon', () => {
    const { container: unknown } = render(<RemediationTypeIcon type="delete_the_internet" showLabel={false} />)
    const { container: code } = render(<RemediationTypeIcon type="code_fix" showLabel={false} />)
    expect(unknown.querySelector('svg')?.getAttribute('class'))
      .not.toBe(code.querySelector('svg')?.getAttribute('class'))
  })
})
