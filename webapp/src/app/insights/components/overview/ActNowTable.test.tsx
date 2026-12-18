/**
 * "Act on these first" holds seven rows, reportable ones first. When the project has more reportable
 * findings than that, the card says how many it left out and opens them all: the Reportable card
 * counts them, so none may be out of reach from the Overview.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { TriageFinding } from '@/lib/triage/layers'
import { actNow, reportableRows, toWorkRow } from '../findings/rows'

vi.mock('next/link', () => ({ default: ({ href, children, ...p }: { href: string; children: ReactNode }) => <a href={href} {...p}>{children}</a> }))

import { ActNowTable } from './OverviewCards'

afterEach(cleanup)

const real = (id: string, over: Partial<TriageFinding> = {}) => toWorkRow({
  id, label: 'Vulnerability', name: `Finding ${id}`, severity: 'high', source: 'nuclei', section: 0,
  triage_run_id: 'run-1', triage_state: 'open', triage_tier: 'T2', triage_priority_score: 59.7,
  triage_status: 'confirmed', triage_source: 'human', triage_decided_by: 'person', triage_confidence: 1,
  triage_reason: null, ...over,
} as TriageFinding)

function draw(rows: ReturnType<typeof real>[], boardState: 'ok' | 'loading' = 'ok') {
  const onReportable = vi.fn()
  render(<ActNowTable rows={actNow(rows)} reportable={reportableRows(rows).length} total={rows.length}
    onOpen={vi.fn()} onAll={vi.fn()} onReportable={onReportable} boardState={boardState} />)
  return onReportable
}

describe('Act on these first', () => {
  test('more reportable findings than rows: it names how many and opens them all', () => {
    const ranked = Array.from({ length: 9 }, (_, i) => real(`r${i}`))
    const notScored = Array.from({ length: 4 }, (_, i) => real(`agent${i}`, {
      section: 1, triage_run_id: '', triage_tier: '', triage_priority_score: null, source: 'agent',
    }))
    const onReportable = draw([...ranked, ...notScored])
    expect(screen.getAllByRole('row').filter(r => r.hasAttribute('data-finding'))).toHaveLength(7)
    expect(screen.getByTestId('act-now-more')).toHaveTextContent('Showing 7 of 13 reportable findings.')
    fireEvent.click(screen.getByRole('button', { name: /All 13 reportable/ }))
    expect(onReportable).toHaveBeenCalledTimes(1)
  })

  test('every reportable finding shown: no footer', () => {
    draw([real('a'), real('b')])
    expect(screen.queryByTestId('act-now-more')).toBeNull()
    expect(screen.queryByRole('button', { name: /reportable/ })).toBeNull()
  })

  test('while the board loads, nothing claims rows are missing', () => {
    draw(Array.from({ length: 9 }, (_, i) => real(`r${i}`)), 'loading')
    expect(screen.queryByTestId('act-now-more')).toBeNull()
  })
})
