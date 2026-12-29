import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { ExpandedRowDetail, CONN_LIST_CAP } from './ExpandedRowDetail'
import type { TableRow } from '../../hooks/useTableData'

afterEach(cleanup)

function row(type: string, properties: Record<string, unknown>, connectionsIn: TableRow['connectionsIn'] = []): TableRow {
  return {
    node: { id: '7', type, name: 'n', properties },
    connectionsIn, connectionsOut: [], getLevel2: () => [], getLevel3: () => [],
  }
}

const lead = { source: 'route_exposure', exposure_kind: 'sensitive_data', needs_agent_confirmation: true,
  leak_signals: ['secret'], anon_status: 200, authed_status: 200 }

describe('ExpandedRowDetail route exposure block', () => {
  it('labels a lead and takes its confirmation from the row\'s own CONFIRMS edge', () => {
    render(<ExpandedRowDetail row={row('Vulnerability', lead)} />)
    const block = screen.getByTestId('route-exposure-detail')
    expect(block).toHaveTextContent('Sensitive data in the answer')
    expect(block).toHaveTextContent('a secret')
    expect(block).toHaveTextContent('anonymous 200 · logged in 200')
    expect(block).toHaveTextContent('waiting for the agent')
    cleanup()

    render(<ExpandedRowDetail row={row('Vulnerability', lead,
      [{ nodeId: '9', nodeName: 'proof', nodeType: 'ChainFinding', relationType: 'CONFIRMS' }])} />)
    expect(screen.getByTestId('route-exposure-detail')).toHaveTextContent('Confirmed by the agent')
  })

  it('keeps the raw properties beside it, after the summary', () => {
    render(<ExpandedRowDetail row={row('Vulnerability', lead)} />)
    expect(screen.getByText('leak_signals')).toBeInTheDocument()
    // A wide table stretches the row past the viewport: the summary must lead.
    const sections = [...screen.getByTestId('route-exposure-detail').parentElement!.children]
    expect(sections[0]).toBe(screen.getByTestId('route-exposure-detail'))
    expect(sections[1]).toHaveTextContent(/^Properties/)
  })

  it('a finding from another source has no block', () => {
    render(<ExpandedRowDetail row={row('Vulnerability', { source: 'nuclei', anon_status: 200 })} />)
    expect(screen.queryByTestId('route-exposure-detail')).toBeNull()
  })
})

describe('ExpandedRowDetail injection point block', () => {
  const point = { source: 'injection_point_scan', injection_class: 'nosql_injection', injection_field: 'brand',
    injection_position: 'body', injection_proof: 'operator', needs_agent_confirmation: true }

  it('labels a lead and takes its confirmation from the row\'s own CONFIRMS edge', () => {
    render(<ExpandedRowDetail row={row('Vulnerability', point)} />)
    const block = screen.getByTestId('injection-point-detail')
    expect(block).toHaveTextContent('NoSQL injection')
    expect(block).toHaveTextContent('an operator and its opposite got opposite answers')
    expect(block).toHaveTextContent('waiting for the agent')
    expect(screen.queryByTestId('route-exposure-detail')).toBeNull()
    cleanup()

    render(<ExpandedRowDetail row={row('Vulnerability', point,
      [{ nodeId: '9', nodeName: 'proof', nodeType: 'ChainFinding', relationType: 'CONFIRMS' }])} />)
    expect(screen.getByTestId('injection-point-detail')).toHaveTextContent('Confirmed by the agent')
  })

  it('a Parameter shows its last test', () => {
    render(<ExpandedRowDetail row={row('Parameter', { injection_hints: ['url_fetch'], injection_result: 'blocked' })} />)
    expect(screen.getByTestId('injection-point-detail')).toHaveTextContent('a firewall answered instead of the site')
  })
})

describe('ExpandedRowDetail connection lists (TABLE-21)', () => {
  const hosts = (count: number, hop: string): TableRow['connectionsIn'] => Array.from({ length: count }, (_, i) => ({
    nodeId: `h${i}`, nodeName: `h${i}.example.com`, nodeType: 'Subdomain', relationType: hop,
  }))

  it('renders a capped page of a long list, and the rest on request', () => {
    const level2 = hosts(450, '2 hops')
    const hub: TableRow = { ...row('Domain', {}), getLevel2: () => level2 }
    render(<ExpandedRowDetail row={hub} />)

    expect(screen.getAllByText(/^h\d+\.example\.com$/)).toHaveLength(CONN_LIST_CAP)
    fireEvent.click(screen.getByRole('button', { name: 'Showing 200 of 450 - Show all' }))
    expect(screen.getAllByText(/^h\d+\.example\.com$/)).toHaveLength(450)
  })

  it('a list under the cap shows every item and no button', () => {
    render(<ExpandedRowDetail row={row('Domain', {}, hosts(12, 'RESOLVES_TO'))} />)
    expect(screen.getAllByText(/^h\d+\.example\.com$/)).toHaveLength(12)
    expect(screen.queryByRole('button', { name: /Show all/ })).toBeNull()
  })

  it('the count beside each title is the whole list, not the page', () => {
    const hub: TableRow = { ...row('Domain', {}), getLevel3: () => hosts(320, '3 hops') }
    render(<ExpandedRowDetail row={hub} />)
    expect(screen.getByText('Level 3 (3 hops)')).toHaveTextContent('320')
  })
})
