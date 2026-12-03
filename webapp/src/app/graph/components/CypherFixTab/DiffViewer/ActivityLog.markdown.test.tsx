/**
 * CFX-2: a new entry, or a chunk that extends the newest reasoning entry, parses the Markdown of
 * that entry only. Every reasoning entry used to be parsed again on every event of the run.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, cleanup } from '@testing-library/react'
import type { ActivityEntry } from '@/lib/cypherfix-types'

const parsed = vi.hoisted(() => [] as string[])
vi.mock('react-markdown', () => ({
  default: ({ children }: { children: string }) => {
    parsed.push(children)
    return <p>{children}</p>
  },
}))

const { ActivityLog } = await import('./ActivityLog')

afterEach(() => {
  cleanup()
  parsed.length = 0
})

const thinking = (id: number, text: string): ActivityEntry => ({ id: `log-${id}`, type: 'thinking', ts: 0, text })

function draw(entries: readonly ActivityEntry[]) {
  return <ActivityLog entries={entries} diffBlocks={[]} onAcceptBlock={() => {}} onRejectBlock={() => {}} />
}

describe('ActivityLog Markdown', () => {
  test('a chunk on the newest entry parses that entry alone', () => {
    const first = [thinking(1, 'one'), thinking(2, 'two'), thinking(3, 'thr')]
    const view = render(draw(first))
    expect(parsed).toEqual(['one', 'two', 'thr'])

    parsed.length = 0
    view.rerender(draw([first[0], first[1], { ...first[2], text: 'three' } as ActivityEntry]))
    expect(parsed).toEqual(['three'])
  })

  test('a new entry parses the new entry alone', () => {
    const first = [thinking(1, 'one'), thinking(2, 'two')]
    const view = render(draw(first))
    parsed.length = 0
    view.rerender(draw([...first, { id: 'log-3', type: 'phase', ts: 0, phase: 'planning_fix', description: '' } as ActivityEntry, thinking(4, 'four')]))
    expect(parsed).toEqual(['four'])
  })
})
