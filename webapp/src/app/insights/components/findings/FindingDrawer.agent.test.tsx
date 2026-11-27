/**
 * The Insights evidence drawer on the RedAmon agent's own finding: an "Agent
 * evidence" section from the board detail's `agent` block, its possible
 * duplicates opening in the drawer itself, and the evidence labelled as the
 * agent's recorded proof. The row's source reads "RedAmon agent", never a
 * bare "agent".
 */
import React from 'react'
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('next/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a>,
}))
vi.mock('@/components/ui', () => ({ Drawer: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }))

import { FindingDrawer } from './FindingDrawer'
import type { TriageFinding } from '@/lib/triage/layers'

const row = {
  id: 'agent-abc', label: 'Vulnerability', name: 'SQL injection in id', severity: 'critical', source: 'agent', section: 1,
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
} as unknown as TriageFinding

function answer(agent: unknown, ownSessions: string[] = []) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/conversations')) {
      return new Response(JSON.stringify(ownSessions.map(sessionId => ({ sessionId, access: { mine: true } }))), { status: 200 })
    }
    const body = url.startsWith('/api/triage/finding')
      ? { row, group: [], detector: { key: '', real: 0, fp: 0 }, ...(agent ? { agent } : {}) }
      : { evidence: 'redacted proof', matches_last_run: true, reviewable: true, not_reviewable_because: null }
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
}

function renderDrawer(onOpenFinding = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <FindingDrawer projectId="p1" row={row} onClose={() => {}} onOpenFinding={onOpenFinding} shareUrl="http://localhost/insights" />
    </QueryClientProvider>,
  )
  return onOpenFinding
}

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe("the Insights drawer on a person's Same as", () => {
  // No run scored it: the decision moved it to Resolved with no stored tier rule.
  const sameAs = {
    ...row, section: 3, triage_state: 'duplicate', triage_status: 'duplicate', triage_source: 'human',
    triage_decided_by: 'person', decided_via: 'app', triage_reason: 'nuclei found it first',
    triage_duplicate_of: 'nuclei-sqli-1', triage_duplicate_of_label: 'Vulnerability', triage_tier_rule: '',
  } as unknown as TriageFinding

  test('names the finding it is the same as, never a false positive', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const body = url.startsWith('/api/conversations') ? []
        : url.startsWith('/api/triage/finding') ? { row: sameAs, group: [], detector: { key: '', real: 0, fp: 0 } }
          : { evidence: '', matches_last_run: true, reviewable: false, not_reviewable_because: null }
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }))
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <FindingDrawer projectId="p1" row={sameAs} onClose={() => {}} onOpenFinding={vi.fn()} shareUrl="http://localhost/insights" />
      </QueryClientProvider>,
    )
    const decision = within((await screen.findByRole('heading', { name: "A person's decision" })).parentElement!)
    expect(decision.getByText('Same as nuclei-sqli-1')).toBeInTheDocument()
    expect(decision.getByText(/nuclei found it first/)).toBeInTheDocument()
    const closed = within(screen.getByRole('heading', { name: 'Resolved' }).parentElement!)
    expect(closed.getByText('Same as nuclei-sqli-1')).toBeInTheDocument()
    expect(screen.queryByText('False positive')).toBeNull()
    expect(screen.queryByText(/marked a false positive/)).toBeNull()
  })
})

describe('the Insights drawer on an agent finding', () => {
  test('shows the agent evidence; a possible duplicate opens in the drawer', async () => {
    answer({
      proven: false, proof_type: null, observations: 1, anchor_state: 'exact', anchor_label: 'Port',
      possible_duplicate_of: ['nuclei-sqli-1'], sessions: [{ chain_id: 'c1', chat_title: 'Chat one', finding_title: 'SQLi', seen_at: null, sightings: 1 }],
      session_count: 1,
    })
    const open = renderDrawer()
    const heading = await screen.findByRole('heading', { name: 'Agent evidence' })
    const section = within(heading.parentElement!)
    expect(section.getByText(/Not demonstrated: the agent's claim/)).toBeInTheDocument()
    expect(section.getByTestId('agent-anchor')).toHaveTextContent('Attached to Port')
    expect(section.getByText('Chat one')).toBeInTheDocument()
    fireEvent.click(section.getByRole('button', { name: 'nuclei-sqli-1' }))
    expect(open).toHaveBeenCalledWith('nuclei-sqli-1', 'Vulnerability')
    expect(await screen.findByText(/The proof the RedAmon agent recorded, shown as untrusted text/)).toBeInTheDocument()
    expect(screen.getByText('· RedAmon agent')).toBeInTheDocument()
  })

  test('"Open chat" links to the graph page\'s chat, on the viewer\'s own session only', async () => {
    answer({
      proven: true, proof_type: 'exploit_success', observations: 2, anchor_state: 'exact', anchor_label: 'BaseURL',
      possible_duplicate_of: [], session_count: 2,
      sessions: [
        { chain_id: 'chat-mine', chat_title: 'My chat', finding_title: 'SQLi', seen_at: null, sightings: 1 },
        { chain_id: 'chat-theirs', chat_title: 'Their chat', finding_title: 'SQLi', seen_at: null, sightings: 1 },
      ],
    }, ['chat-mine'])
    renderDrawer()
    const link = await screen.findByRole('link', { name: 'Open the chat My chat' })
    expect(link.getAttribute('href')).toBe('/graph?project=p1&chat=chat-mine')
    expect(screen.queryByRole('link', { name: 'Open the chat Their chat' })).toBeNull()
  })

  test('a detail without an agent block (a scanner finding, or an older agent) shows no agent section', async () => {
    answer(null)
    renderDrawer()
    expect(await screen.findByText(/Scanner output, shown as untrusted text/)).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Agent evidence' })).toBeNull()
  })
})
