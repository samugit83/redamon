/**
 * How the log shows the end of a CodeFix run.
 *
 * A run that did not finish pushes nothing (CypherFix bug 3) and ends as `incomplete`; it must not
 * read as a success. The finished endings keep the green check; `incomplete` and `error` show a
 * warning instead.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import { ActivityLog } from './ActivityLog'

afterEach(cleanup)

function ending(completionStatus: string) {
  render(
    <ActivityLog
      entries={[{ id: 'log-1', type: 'complete', ts: 0, completionStatus }]}
      diffBlocks={[]}
      onAcceptBlock={vi.fn()}
      onRejectBlock={vi.fn()}
    />,
  )
  return screen.getByText(/^CodeFix /)
}

describe('the ending of a run', () => {
  test.each(['incomplete', 'error'])('%s shows a warning, not the success check', (status) => {
    const entry = ending(status)
    expect(entry).toHaveTextContent(`CodeFix ${status}`)
    expect(entry).toHaveClass('unfinishedEntry')
    expect(entry).not.toHaveClass('completeEntry')
    expect(screen.getByLabelText('not finished')).toBeInTheDocument()
  })

  test.each([
    ['completed', 'CodeFix completed successfully'],
    ['pr_created', 'CodeFix pr_created'],
    ['no_fix', 'CodeFix no_fix'],
  ])('%s keeps the success check', (status, text) => {
    const entry = ending(status)
    expect(entry).toHaveTextContent(text)
    expect(entry).toHaveClass('completeEntry')
    expect(screen.queryByLabelText('not finished')).toBeNull()
  })
})
