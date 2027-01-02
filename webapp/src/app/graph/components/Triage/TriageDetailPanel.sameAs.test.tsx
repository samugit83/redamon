/**
 * "Same as" in the Priority Board's detail panel: a person marks the RedAmon
 * agent's finding the same as a recon finding, which keeps its own rank.
 *
 * - the picker lists the agent's possible duplicates first, then searches the
 *   project's scanner findings, and sends the one picked;
 * - a standing decision names its target (or says a rescan removed it) and
 *   offers Reset;
 * - a recon finding lists the agent findings marked the same as it;
 * - a person who may not decide sees the action disabled.
 */
import React from 'react'
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, within, fireEvent, waitFor } from '@testing-library/react'

const refusal = vi.hoisted(() => ({ text: null as string | null }))
vi.mock('@/hooks/useRefusal', () => ({ useRefusal: () => (refusal.text ? { text: refusal.text } : null) }))
vi.mock('next/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a>,
}))

import { TriageDetailPanel } from './TriageDetailPanel'

const agentRow = {
  id: 'agent-abc', label: 'Vulnerability', name: 'SQL injection in the login form', severity: 'high', source: 'agent',
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
}
const agentBlock = {
  proven: false, observations: 2, anchor_state: 'exact', anchor_label: 'IP',
  possible_duplicate_of: ['nuclei-sqli-1', 'nuclei-muted-1'], sessions: [], session_count: 0,
}
const scanner = (id: string, name: string, host = 'app.example.test') => ({
  id, label: 'Vulnerability', name, severity: 'high', source: 'nuclei', host,
  triage_status: 'unreviewed', triage_confidence: null, triage_reason: null,
})
const SCANNERS = [
  scanner('nuclei-sqli-1', 'SQL injection in id'),
  scanner('nuclei-xss-2', 'Reflected XSS in q', 'shop.example.test'),
]
const sameAsRow = {
  ...agentRow, triage_status: 'duplicate', triage_source: 'human', decided_via: 'app',
  triage_decided_by: 'person', triage_state: 'duplicate', triage_verdict_at: '2026-11-27T10:00:00Z',
  triage_duplicate_of: 'nuclei-sqli-1', triage_duplicate_of_label: 'Vulnerability',
}

function serve(detail: Record<string, unknown>, findings: unknown[] = SCANNERS) {
  const fn = vi.fn(async (url: string) => {
    const body = url.startsWith('/api/triage/finding?') ? detail
      : url.startsWith('/api/triage/findings') ? { findings, total: findings.length }
        : { evidence: '', matches_last_run: true, reviewable: false, not_reviewable_because: null,
            review_survives_rescan: true }
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  vi.stubGlobal('fetch', fn)
  return fn
}

function renderPanel(row: Record<string, unknown>, props: Partial<React.ComponentProps<typeof TriageDetailPanel>> = {}) {
  const onVerdict = vi.fn(async () => ({ ok: true }) as const)
  render(
    <TriageDetailPanel projectId="p1" target={{ id: String(row.id), label: 'Vulnerability', name: String(row.name) }}
      row={null} onClose={() => {}} onVerdict={onVerdict} onGone={() => {}} onReload={() => {}} {...props} />,
  )
  return { onVerdict }
}

const decision = async () => (await screen.findByRole('heading', { name: 'Decision' })).parentElement!

beforeEach(() => { refusal.text = null })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the Same as picker', () => {
  test("lists the agent's possible duplicates first, only those on the board, and sends the one picked", async () => {
    const fetchMock = serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    const { onVerdict } = renderPanel(agentRow)
    const section = within(await decision())
    fireEvent.change(section.getByLabelText('Reason (optional)'), { target: { value: 'nuclei saw it first' } })
    const opener = section.getByRole('button', { name: /Same as…/ })
    expect(opener).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(opener)
    expect(opener).toHaveAttribute('aria-expanded', 'true')
    const suggested = await section.findByRole('list', { name: 'Possible duplicates' })
    expect(section.getByLabelText('Search the scanner findings')).toHaveFocus()
    expect(section.queryByTestId('same-as-proof-warning')).toBeNull()
    const items = within(suggested).getAllByRole('button')
    expect(items).toHaveLength(1)
    expect(items[0]).toHaveTextContent('SQL injection in id')
    const picked = fetchMock.mock.calls.map(c => String(c[0])).find(u => u.startsWith('/api/triage/findings'))
    expect(picked).toBe('/api/triage/findings?projectId=p1&foundBy=scanners')
    fireEvent.click(items[0])
    await waitFor(() => expect(onVerdict).toHaveBeenCalledWith('duplicate', 'nuclei saw it first',
      { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id' }))
    await waitFor(() => expect(section.queryByRole('group', { name: 'Same as which finding' })).toBeNull())
  })

  test('searches the scanner findings by name, host or id, and never offers an agent finding', async () => {
    serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock },
      [...SCANNERS, { ...scanner('agent-other', 'Another agent finding'), source: 'agent' }])
    renderPanel(agentRow)
    const section = within(await decision())
    fireEvent.click(section.getByRole('button', { name: /Same as…/ }))
    const search = await section.findByLabelText('Search the scanner findings')
    fireEvent.change(search, { target: { value: 'shop.example' } })
    const matches = within(section.getByRole('list', { name: 'Matching findings' })).getAllByRole('button')
    expect(matches.map(m => m.textContent)).toEqual([expect.stringContaining('Reflected XSS in q')])
    fireEvent.change(search, { target: { value: 'agent' } })
    expect(section.getByText('No scanner finding on the board matches.')).toBeInTheDocument()
  })

  test('Cancel closes it without a verdict', async () => {
    serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    const { onVerdict } = renderPanel(agentRow)
    const section = within(await decision())
    fireEvent.click(section.getByRole('button', { name: /Same as…/ }))
    fireEvent.click(await section.findByRole('button', { name: 'Cancel' }))
    expect(section.queryByRole('group', { name: 'Same as which finding' })).toBeNull()
    expect(onVerdict).not.toHaveBeenCalled()
  })

  test('a person who may not decide sees it disabled, with the reason', async () => {
    refusal.text = 'Your share of this project is Read: decisions need triage:verdict'
    serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    renderPanel(agentRow)
    const button = within(await decision()).getByRole('button', { name: /Same as…/ })
    expect(button).toBeDisabled()
    expect(button.getAttribute('title')).toContain('triage:verdict')
  })
})

describe('the Same as picker on a finding of the Injection Point Scan', () => {
  const lead = { ...agentRow, id: 'injection_point_1', name: 'Possible SQL injection', source: 'injection_point_scan' }

  test('it is offered, and only findings of other scanners can be picked', async () => {
    serve({ found: true, row: lead, group: [], detector: { key: '', real: 0, fp: 0 } }, [...SCANNERS,
      { ...scanner('injection_point_2', 'SQL injection, another field'), source: 'injection_point_scan' },
      { ...scanner('agent-other', 'SQL injection the agent found'), source: 'agent' }])
    const { onVerdict } = renderPanel(lead)
    const section = within(await decision())
    fireEvent.click(section.getByRole('button', { name: /Same as…/ }))
    fireEvent.change(await section.findByLabelText('Search the scanner findings'), { target: { value: 'sql' } })
    const items = within(section.getByRole('list', { name: 'Matching findings' })).getAllByRole('button')
    expect(items.map(m => m.textContent)).toEqual([expect.stringContaining('SQL injection in id')])
    fireEvent.click(items[0])
    await waitFor(() => expect(onVerdict).toHaveBeenCalledWith('duplicate', '',
      { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id' }))
  })

  test('another scanner\'s finding still has no Same as', async () => {
    serve({ found: true, row: SCANNERS[0], group: [], detector: { key: '', real: 0, fp: 0 } })
    renderPanel(SCANNERS[0])
    expect(within(await decision()).queryByRole('button', { name: /Same as…/ })).toBeNull()
  })

  test('the finding it was marked the same as names the scan', async () => {
    serve({ found: true, row: SCANNERS[0], group: [], detector: { key: '', real: 0, fp: 0 },
      agent_duplicates: [{ id: lead.id, name: lead.name, source: lead.source, proven: false, observations: 0,
        marked_at: '2026-11-27T10:00:00Z' }] })
    renderPanel(SCANNERS[0])
    expect(await screen.findByRole('heading', { name: 'Also found by the Injection Point Scan' })).toBeInTheDocument()
    const listed = screen.getByTestId('agent-duplicates')
    expect(listed).toHaveTextContent('Injection Point Scan · marked')
    expect(listed).not.toHaveTextContent('demonstrated')
  })
})

describe('a standing Same as', () => {
  test('names the finding it duplicates, opens it, and offers Reset', async () => {
    serve({ found: true, row: sameAsRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock,
            duplicate_of: { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id', muted: false, gone: false } })
    const onOpenFinding = vi.fn()
    renderPanel(sameAsRow, { onOpenFinding })
    const section = within(await decision())
    expect(section.getByText('You: Same as')).toBeInTheDocument()
    expect(section.getByTestId('same-as')).toHaveTextContent('Same as SQL injection in id')
    fireEvent.click(section.getByRole('button', { name: 'SQL injection in id' }))
    expect(onOpenFinding).toHaveBeenCalledWith(
      { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id' }, { muted: false })
    expect(section.getByRole('button', { name: /Reset/ })).toBeInTheDocument()
  })

  test('says when a rescan removed its target, and still offers Reset', async () => {
    serve({ found: true, row: sameAsRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock,
            duplicate_of: { id: 'nuclei-sqli-1', label: 'Vulnerability', name: '', muted: false, gone: true } })
    renderPanel(sameAsRow, { onOpenFinding: vi.fn() })
    const section = within(await decision())
    expect(section.getByTestId('same-as')).toHaveTextContent('Same as nuclei-sqli-1')
    expect(section.getByText(/Its target is gone: a rescan removed it/)).toBeInTheDocument()
    expect(section.queryByRole('button', { name: 'nuclei-sqli-1' })).toBeNull()
    expect(section.queryByRole('link', { name: 'nuclei-sqli-1' })).toBeNull()
    expect(section.getByRole('button', { name: /Reset/ })).toBeInTheDocument()
  })

  test('a muted target is opened with that said, so the board can say why it cannot show it', async () => {
    serve({ found: true, row: sameAsRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock,
            duplicate_of: { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id', muted: true, gone: false } })
    const onOpenFinding = vi.fn()
    renderPanel(sameAsRow, { onOpenFinding })
    const section = within(await decision())
    expect(section.getByTestId('same-as')).toHaveTextContent('(muted)')
    fireEvent.click(section.getByRole('button', { name: 'SQL injection in id' }))
    expect(onOpenFinding).toHaveBeenCalledWith(
      { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id' }, { muted: true })
  })

  test('without the agent block it still names its target, and offers no new Same as', async () => {
    serve({ found: true, row: sameAsRow, group: [], detector: { key: '', real: 0, fp: 0 },
            duplicate_of: { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id', muted: false, gone: false } })
    renderPanel(sameAsRow)
    const section = within(await decision())
    expect(section.getByTestId('same-as')).toHaveTextContent('Same as SQL injection in id')
    expect(section.queryByRole('button', { name: /Same as…/ })).toBeNull()
  })

  test('on a demonstrated finding it says the demonstration did not move to the target', async () => {
    serve({ found: true, row: sameAsRow, group: [], detector: { key: '', real: 0, fp: 0 },
            agent: { ...agentBlock, proven: true, proof_type: 'exploit_success' },
            duplicate_of: { id: 'nuclei-sqli-1', label: 'Vulnerability', name: 'SQL injection in id', muted: false, gone: false } })
    renderPanel(sameAsRow)
    const note = within(await decision()).getByTestId('same-as-demonstrated')
    expect(note).toHaveTextContent('The demonstration stays with this finding and did not move to SQL injection in id')
    expect(note).toHaveTextContent('mark that finding Real if it should rank as proven')
  })
})

describe('the picker on a demonstrated finding', () => {
  test('warns that the demonstration stays here; an undemonstrated one carries no warning', async () => {
    serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 },
            agent: { ...agentBlock, proven: true, proof_type: 'exploit_success' } })
    renderPanel(agentRow)
    let section = within(await decision())
    fireEvent.click(section.getByRole('button', { name: /Same as…/ }))
    expect(await section.findByTestId('same-as-proof-warning'))
      .toHaveTextContent('The demonstration stays with it and will not move to the finding you pick')
    cleanup()
    serve({ found: true, row: agentRow, group: [], detector: { key: '', real: 0, fp: 0 }, agent: agentBlock })
    renderPanel(agentRow)
    section = within(await decision())
    fireEvent.click(section.getByRole('button', { name: /Same as…/ }))
    await section.findByLabelText('Search the scanner findings')
    expect(section.queryByTestId('same-as-proof-warning')).toBeNull()
  })
})

describe('a recon finding', () => {
  test('lists the agent findings marked the same as it, and offers no Same as itself', async () => {
    const recon = SCANNERS[0]
    serve({ found: true, row: recon, group: [], detector: { key: '', real: 0, fp: 0 },
            agent_duplicates: [{ id: 'agent-abc', name: 'SQL injection in the login form', proven: true,
                                 observations: 3, marked_at: '2026-11-27T10:00:00Z' }] })
    renderPanel(recon)
    const heading = await screen.findByRole('heading', { name: 'Also found by the RedAmon agent' })
    const list = within(heading.parentElement!).getByTestId('agent-duplicates')
    const link = within(list).getByRole('link', { name: 'SQL injection in the login form' })
    expect(link.getAttribute('href')).toContain('finding=agent-abc')
    expect(list).toHaveTextContent('demonstrated · seen 3 times')
    expect(within(await decision()).queryByRole('button', { name: /Same as/ })).toBeNull()
  })

  test('with none marked, there is no such section', async () => {
    serve({ found: true, row: SCANNERS[0], group: [], detector: { key: '', real: 0, fp: 0 } })
    renderPanel(SCANNERS[0])
    await decision()
    expect(screen.queryByRole('heading', { name: 'Also found by the RedAmon agent' })).toBeNull()
  })
})
