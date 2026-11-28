/**
 * Affected assets render, with their real total (CypherFix bug 2).
 *
 * Triage stores up to five host strings plus a count; the panel read each row as
 * `{type, name, url, ip}`, so every row rendered blank, and titled the list with
 * its length, so 40 affected hosts read as 5.
 *
 * Run: npx vitest run src/app/graph/components/CypherFixTab/RemediationDetail/EvidenceSection.test.tsx
 */
import { describe, test, expect, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import type { Remediation } from '@/lib/cypherfix-types'
import { EvidenceSection } from './EvidenceSection'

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

const FIVE = ['a.example.test', 'b.example.test', 'c.example.test', 'd.example.test', 'e.example.test']

afterEach(cleanup)

describe('affected assets', () => {
  test('string rows render as host names', () => {
    render(<EvidenceSection remediation={remediation({ affectedAssets: FIVE, affectedAssetCount: 5 })} />)
    for (const host of FIVE) expect(screen.getByText(host)).toBeInTheDocument()
    expect(screen.getByText('Affected Assets (5)')).toBeInTheDocument()
  })

  test('the header gives the total when more hosts are affected than listed', () => {
    render(<EvidenceSection remediation={remediation({ affectedAssets: FIVE, affectedAssetCount: 40 })} />)
    expect(screen.getByText('Affected Assets (40), showing 5')).toBeInTheDocument()
  })

  test('an object row an older run stored shows its name', () => {
    const legacy = [
      { type: 'subdomain', name: 'old.example.test', url: 'https://old.example.test/login' },
      { type: 'ip', ip: '192.0.2.10', port: 8080 },
      'new.example.test',
      { type: 'nothing' },
    ] as unknown as string[]
    render(<EvidenceSection remediation={remediation({ affectedAssets: legacy })} />)
    expect(screen.getByText('old.example.test')).toBeInTheDocument()
    expect(screen.getByText('192.0.2.10')).toBeInTheDocument()
    expect(screen.getByText('new.example.test')).toBeInTheDocument()
    expect(screen.getByText('Affected Assets (3)')).toBeInTheDocument()
  })

  test('a row from before the count existed is titled by its list', () => {
    render(<EvidenceSection remediation={remediation({ affectedAssets: FIVE.slice(0, 2), affectedAssetCount: 0 })} />)
    expect(screen.getByText('Affected Assets (2)')).toBeInTheDocument()
  })

  test('a protected row whose refreshed count fell under its old list never reads lower than the list', () => {
    render(<EvidenceSection remediation={remediation({ affectedAssets: FIVE, affectedAssetCount: 3 })} />)
    expect(screen.getByText('Affected Assets (5)')).toBeInTheDocument()
  })

  test('no hosts, no section', () => {
    render(<EvidenceSection remediation={remediation({ affectedAssets: [], affectedAssetCount: 0 })} />)
    expect(screen.queryByText(/Affected Assets/)).toBeNull()
  })
})

describe('root cause in code (white-box)', () => {
  test('each place renders with its role and symbol', () => {
    render(<EvidenceSection remediation={remediation({ codeLocations: ['app/db.py:21 (sink search)', 'app/routes.py:18-20'] })} />)
    const block = screen.getByTestId('remediation-code-locations')
    expect(block.textContent).toContain('Root cause in code (2)')
    expect(block.textContent).toContain('app/db.py:21')
    expect(block.textContent).toContain('sink · search')
    expect(block.textContent).toContain('app/routes.py:18-20')
  })

  test('a fix item without any, or from an older row, shows no such block', () => {
    render(<EvidenceSection remediation={remediation({})} />)
    expect(screen.queryByTestId('remediation-code-locations')).toBeNull()
    cleanup()
    render(<EvidenceSection remediation={remediation({ codeLocations: [] })} />)
    expect(screen.queryByTestId('remediation-code-locations')).toBeNull()
  })
})
