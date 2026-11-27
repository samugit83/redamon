/**
 * The Priority Board's detail panel on the RedAmon agent's own finding: an
 * "Agent evidence" section from the detail's `agent` block (demonstrated, the
 * proof type, times seen, the live sessions, the anchor, possible duplicates),
 * and the Evidence section says it is the agent's recorded proof. A scanner
 * finding's detail carries no block and shows no section.
 */
import React from 'react'
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, within, waitFor, fireEvent } from '@testing-library/react'

vi.mock('@/hooks/useRefusal', () => ({ useRefusal: () => null }))
vi.mock('next/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a>,
}))

import { TriageDetailPanel } from './TriageDetailPanel'

const row = {
  id: 'agent-abc', label: 'Vulnerability', name: 'SQL injection in id', severity: 'critical', source: 'agent',
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
}
const agentBlock = {
  proven: true, proof_type: 'access_gained', proven_at: '2026-11-20T10:15:00Z', observations: 4,
  anchor_state: 'coarse', anchor_label: 'BaseURL', possible_duplicate_of: ['nuclei-sqli-1', 'gvm-7'],
  sessions: [
    { chain_id: 'chat-2', chat_title: 'Second look', finding_title: 'Logged in as admin', seen_at: '2026-11-22T08:30:00Z', sightings: 1 },
    { chain_id: 'chat-1', chat_title: null, finding_title: 'SQLi on id', seen_at: '2026-11-20T10:15:00Z', sightings: 3 },
  ],
  session_count: 25,
}

function answer(detail: Record<string, unknown>) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const body = url.startsWith('/api/triage/finding')
      ? detail
      : { evidence: 'redacted proof', matches_last_run: true, reviewable: true, not_reviewable_because: null, review_survives_rescan: true }
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
}

function renderPanel(openChat?: React.ComponentProps<typeof TriageDetailPanel>['openChat']) {
  return render(
    <TriageDetailPanel projectId="p1" target={{ id: row.id, label: row.label, name: row.name }} row={null}
      onClose={() => {}} onVerdict={async () => ({ ok: true }) as never} onGone={() => {}} onReload={() => {}}
      openChat={openChat} />,
  )
}

beforeEach(() => vi.unstubAllGlobals())
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the detail panel on an agent finding', () => {
  test('shows the Agent evidence section from the detail\'s agent block', async () => {
    answer({ row, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    renderPanel()
    const section = (await screen.findByRole('heading', { name: 'Agent evidence' })).parentElement!
    const panel = within(section)
    expect(panel.getByTestId('agent-demonstrated')).toHaveTextContent('Demonstrated by the RedAmon agent (access gained)')
    expect(panel.getByText(/Seen 4 times/)).toHaveTextContent('25 live sessions')
    expect(panel.getByTestId('agent-anchor')).toHaveTextContent('Attached to BaseURL: recon no longer has the exact place the agent named')
    const items = panel.getAllByRole('listitem').map(li => li.textContent ?? '')
    expect(items[0]).toContain('Second look')
    expect(items[1]).toContain('Untitled chat')
    expect(items[1]).toContain('3 sightings')
    expect(panel.getByText('Showing the newest 2 of 25 sessions.')).toBeInTheDocument()
    const dup = panel.getByRole('link', { name: 'nuclei-sqli-1' })
    expect(dup.getAttribute('href')).toContain('finding=nuclei-sqli-1')
    expect(dup.getAttribute('href')).toContain('label=Vulnerability')
  })

  test('the Evidence section names the agent\'s recorded proof, not scanner output', async () => {
    answer({ row, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    renderPanel()
    await screen.findByRole('heading', { name: 'Agent evidence' })
    await waitFor(() => expect(screen.getByText(/The proof the RedAmon agent recorded, with secret-shaped values/)).toBeInTheDocument())
    expect(screen.queryByText(/^Scanner output/)).toBeNull()
  })

  test('without "Open chat" wired, the sessions are listed by title and offer no dead button', async () => {
    answer({ row, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    renderPanel()
    await screen.findByRole('heading', { name: 'Agent evidence' })
    expect(screen.queryByRole('button', { name: /Open the chat/ })).toBeNull()
  })

  test('"Open chat" is offered only on the viewer\'s own session, and opens it', async () => {
    answer({ row, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    const onOpen = vi.fn()
    renderPanel({ isOwn: chainId => chainId === 'chat-2', onOpen })
    await screen.findByRole('heading', { name: 'Agent evidence' })
    const buttons = screen.getAllByRole('button', { name: /^Open the chat/ })
    expect(buttons).toHaveLength(1)
    expect(buttons[0]).toHaveAccessibleName('Open the chat Second look')
    fireEvent.click(buttons[0])
    expect(onOpen).toHaveBeenCalledWith('chat-2')
  })

  test('a scanner finding\'s detail has no agent block and no section', async () => {
    answer({ row: { ...row, source: 'nuclei' }, group: [], detector: { key: '', real: 0, fp: 0 } })
    renderPanel()
    await screen.findByRole('heading', { name: 'Rules' })
    expect(screen.queryByRole('heading', { name: 'Agent evidence' })).toBeNull()
    await waitFor(() => expect(screen.getByText(/Scanner output, with secret-shaped values/)).toBeInTheDocument())
  })
})
