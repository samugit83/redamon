/**
 * The AI Gauntlet findings table (AAS-5): up to 2,000 findings rendered at once, re-sorted on
 * every render the run's log stream caused. It now shows a page at a time, sorts once per
 * finding set and direction, and the sort covers every finding while the paging covers its
 * result.
 *
 * Run: npx vitest run src/app/ai-attack-surface/FindingsTable.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import type { AiFinding } from '@/lib/aiAttackSurface'

const sortSpy = vi.hoisted(() => ({ calls: 0 }))
vi.mock('@/app/graph/components/RedZoneTables/updatedAt', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/app/graph/components/RedZoneTables/updatedAt')>()
  return {
    ...actual,
    sortByUpdatedAt: (...args: Parameters<typeof actual.sortByUpdatedAt>) => {
      sortSpy.calls++
      return actual.sortByUpdatedAt(...args)
    },
  }
})

import { FindingsTable, FINDINGS_PAGE_SIZE } from './FindingsTable'

/**
 * `count` findings against example.com; finding i was written at minute (7·i mod count), a
 * permutation, so no correct order is the insertion order.
 */
function findings(count: number): AiFinding[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `aiatk_${i}`, nodeId: String(1000 + i), source: 'garak', name: `f${i}`, severity: 'high', type: 'llm',
    owaspLlmId: 'LLM01', asr: 0.5, trials: 2, payloadClass: `probe-${i}`, oracleKind: null,
    atlasTechnique: null, probePackVersion: null, transcriptRef: null, evidence: `hits=${i}`,
    description: null, targetType: 'llm-chat', target: 'https://ai.example.com', endpointPath: '/v1/chat',
    updatedAt: new Date(Date.UTC(2026, 0, 1, 0, (i * 7) % count)).toISOString(),
  } as AiFinding))
}

const minute = (f: AiFinding) => Date.parse((f as { updatedAt?: string }).updatedAt!)
const attacks = (container: HTMLElement) =>
  [...container.querySelectorAll('tbody tr')].map(r => r.querySelectorAll('td')[3].textContent)

afterEach(() => {
  cleanup()
  sortSpy.calls = 0
})

describe('the AI Gauntlet findings table', () => {
  test('shows a page of the newest findings of the whole set, then more on request', () => {
    const all = findings(230)
    const newest = [...all].sort((a, b) => minute(b) - minute(a)).map(f => f.payloadClass)
    const { container } = render(<FindingsTable findings={all} projectId="p1" />)

    expect(attacks(container)).toEqual(newest.slice(0, FINDINGS_PAGE_SIZE))
    fireEvent.click(screen.getByRole('button', { name: /Showing 50 of 230 - Show more/ }))
    expect(attacks(container)).toEqual(newest.slice(0, 2 * FINDINGS_PAGE_SIZE))
  })

  test('reversing the sort shows the oldest of the whole set first', () => {
    const all = findings(230)
    const oldest = [...all].sort((a, b) => minute(a) - minute(b)).map(f => f.payloadClass)
    const { container } = render(<FindingsTable findings={all} projectId="p1" />)

    fireEvent.click(screen.getByRole('columnheader', { name: /Updated/ }))
    expect(attacks(container)).toEqual(oldest.slice(0, FINDINGS_PAGE_SIZE))
  })

  test('a short list has no Show more', () => {
    render(<FindingsTable findings={findings(12)} projectId="p1" />)
    expect(screen.queryByRole('button', { name: /Show more/ })).toBeNull()
    expect(screen.getAllByRole('row')).toHaveLength(13)
  })

  test('no findings render nothing', () => {
    const { container } = render(<FindingsTable findings={[]} projectId="p1" />)
    expect(container.innerHTML).toBe('')
  })

  test('sorts once per finding set, not on every render of the page', () => {
    const all = findings(230)
    function Page({ log, list }: { log: number; list: AiFinding[] }) {
      return <><pre>{log}</pre><FindingsTable findings={list} projectId="p1" /></>
    }
    const { rerender } = render(<Page log={0} list={all} />)
    expect(sortSpy.calls).toBe(1)

    // A running tool streams its log: the page renders again, the findings are the same.
    for (let line = 1; line <= 20; line++) rerender(<Page log={line} list={all} />)
    expect(sortSpy.calls).toBe(1)

    // The run finished and its findings were read again.
    rerender(<Page log={21} list={findings(231)} />)
    expect(sortSpy.calls).toBe(2)
  })
})
