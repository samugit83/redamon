/**
 * The Node Inspector's "Agent evidence" panel on a Vulnerability the RedAmon
 * agent recorded itself: built from the node's own facts and the EVIDENCES
 * links the graph payload holds, so it needs no other permission than the
 * graph. A scanner's Vulnerability shows no such panel.
 */
import React from 'react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, within, fireEvent } from '@testing-library/react'
import { AlertProvider, ToastProvider } from '@/components/ui'
import { NodeDrawer } from './NodeDrawer'
import type { GraphData, GraphNode } from '../../types'

vi.mock('next/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a>,
}))

const agentVuln: GraphNode = {
  id: '10', type: 'Vulnerability', name: 'SQL injection in id',
  properties: {
    id: 'agent-abc', source: 'agent', severity: 'critical', project_id: 'p1',
    agent_proven: true, agent_proof_type: 'exploit_success', agent_proven_at: '2026-11-20T10:15:00Z',
    agent_observations: 3, agent_anchor_state: 'exact', agent_anchor_label: 'BaseURL',
    possible_duplicate_of: ['nuclei-sqli-1'],
  },
}
const chain = (id: string, chainId: string, title: string): GraphNode =>
  ({ id, type: 'AttackChain', name: title, properties: { chain_id: chainId, title } })
const sighting = (id: string, chainId: string, title: string, created: string): GraphNode =>
  ({ id, type: 'ChainFinding', name: title, properties: { chain_id: chainId, title, created_at: created } })

const graphData: GraphData = {
  projectId: 'p1',
  nodes: [
    agentVuln,
    chain('20', 'chat-1', 'Testing the orders API'),
    chain('21', 'chat-2', 'Second look'),
    sighting('30', 'chat-1', 'SQLi on id', '2026-11-20T10:15:00Z'),
    sighting('31', 'chat-1', 'SQLi on id again', '2026-11-21T09:00:00Z'),
    sighting('32', 'chat-2', 'Dumped orders', '2026-11-22T08:30:00Z'),
    sighting('33', 'chat-3', 'Unrelated', '2026-11-22T08:30:00Z'),
  ],
  links: [
    { source: '30', target: '10', type: 'EVIDENCES' },
    { source: '31', target: '10', type: 'EVIDENCES' },
    { source: '32', target: '10', type: 'EVIDENCES' },
    { source: '33', target: '10', type: 'PRODUCED' },
  ],
}

function renderDrawer(node: GraphNode, data: GraphData = graphData, openChat?: React.ComponentProps<typeof NodeDrawer>['openChat']) {
  return render(
    <AlertProvider>
      <ToastProvider>
        <NodeDrawer node={node} isOpen onClose={() => {}} graphData={data} projectName="Lab" openChat={openChat} />
      </ToastProvider>
    </AlertProvider>,
  )
}

afterEach(cleanup)

describe('the Node Inspector on an agent finding', () => {
  it('shows the proof, the times seen, the anchor and the live sessions, newest first', () => {
    renderDrawer(agentVuln)
    const panel = within(screen.getByTestId('agent-evidence-section'))
    expect(panel.getByRole('heading', { name: 'Agent evidence' })).toBeInTheDocument()
    expect(panel.getByTestId('agent-demonstrated')).toHaveTextContent('Demonstrated by the RedAmon agent (exploit success)')
    expect(panel.getByText(/Seen 3 times/)).toHaveTextContent('2 live sessions')
    expect(panel.getByTestId('agent-anchor')).toHaveTextContent('Attached to BaseURL')
    const sessions = panel.getAllByRole('listitem').map(li => li.textContent)
    expect(sessions[0]).toContain('Second look')
    expect(sessions[0]).toContain('Dumped orders')
    expect(sessions[1]).toContain('Testing the orders API')
    expect(sessions[1]).toContain('2 sightings')
    expect(sessions[1]).toContain('SQLi on id again')
  })

  it('links each possible duplicate to the Priority Board', () => {
    renderDrawer(agentVuln)
    const link = within(screen.getByTestId('agent-evidence-section')).getByRole('link', { name: 'nuclei-sqli-1' })
    expect(link.getAttribute('href')).toContain('table=triage')
    expect(link.getAttribute('href')).toContain('finding=nuclei-sqli-1')
  })

  it('says when every chat that saw it was deleted, and the finding was kept', () => {
    renderDrawer(agentVuln, { projectId: 'p1', nodes: [agentVuln], links: [] })
    expect(screen.getByText(/No live session: every chat that saw it was deleted/)).toBeInTheDocument()
  })

  it('an undemonstrated finding whose host left recon says both', () => {
    renderDrawer({ ...agentVuln, properties: { ...agentVuln.properties, agent_proven: false, agent_anchor_state: 'host_gone', agent_anchor_label: 'Domain' } })
    const panel = within(screen.getByTestId('agent-evidence-section'))
    expect(panel.getByText(/Not demonstrated: the agent's claim/)).toBeInTheDocument()
    expect(panel.getByTestId('agent-anchor')).toHaveTextContent('no longer in the recon graph')
    expect(panel.getByTestId('agent-anchor')).toHaveTextContent('the next triage run counts it as resolved')
  })

  it('says it was counted as resolved only once a triage run marked it gone', () => {
    renderDrawer({ ...agentVuln, properties: { ...agentVuln.properties, agent_anchor_state: 'host_gone', agent_anchor_label: 'Domain', triage_state: 'gone' } })
    expect(within(screen.getByTestId('agent-evidence-section')).getByTestId('agent-anchor'))
      .toHaveTextContent('a triage run counted it as resolved')
  })

  it('offers "Open chat" on the viewer\'s own session only: a collaborator\'s session gets no button', () => {
    const onOpen = vi.fn()
    renderDrawer(agentVuln, graphData, { isOwn: chainId => chainId === 'chat-1', onOpen })
    const panel = within(screen.getByTestId('agent-evidence-section'))
    const buttons = panel.getAllByRole('button', { name: /^Open the chat/ })
    expect(buttons).toHaveLength(1)
    fireEvent.click(buttons[0])
    expect(onOpen).toHaveBeenCalledWith('chat-1')
  })

  it('a scanner finding has no agent panel', () => {
    renderDrawer({ ...agentVuln, properties: { ...agentVuln.properties, source: 'nuclei' } })
    expect(screen.queryByTestId('agent-evidence-section')).toBeNull()
  })
})

describe("the Node Inspector's disposition once the agent proved a finding, before any triage run", () => {
  const lead: GraphNode = {
    id: '11', type: 'Vulnerability', name: 'Possible template injection',
    properties: { id: 'ip-1', source: 'injection_point_scan', severity: 'medium', project_id: 'p1' },
  }
  const confirming = (finding_type: string, confidence: number): GraphData => ({
    projectId: 'p1',
    nodes: [lead, { id: '40', type: 'ChainFinding', name: 'Confirmed', properties: { finding_type, confidence } }],
    links: [{ source: '40', target: '11', type: 'CONFIRMS' }],
  })

  it("its own demonstrated finding is Reportable, and one it only claims is not", () => {
    renderDrawer(agentVuln)
    expect(screen.getByText('Reportable')).toBeInTheDocument()
    cleanup()
    renderDrawer({ ...agentVuln, properties: { ...agentVuln.properties, agent_proven: false } })
    expect(screen.getByText('Candidate, not triaged yet')).toBeInTheDocument()
  })

  it("a scanner's finding it confirmed is Reportable, and a guess is not", () => {
    renderDrawer(lead, confirming('vulnerability_confirmed', 90))
    expect(screen.getByText('Reportable')).toBeInTheDocument()
    cleanup()
    renderDrawer(lead, confirming('vulnerability_confirmed', 50))
    expect(screen.getByText('Candidate, not triaged yet')).toBeInTheDocument()
  })
})
