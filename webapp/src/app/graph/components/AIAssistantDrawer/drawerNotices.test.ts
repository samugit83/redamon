/**
 * The toast after a conversation delete that went through with cleanup steps that did not: each step
 * the route reports (conversations/[id] DELETE) is named in its own words, with its cause.
 *
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { deleteWarningsText } from './drawerNotices'

describe('deleteWarningsText', () => {
  test.each([
    [{ step: 'agent_stop', code: 'agent_unreachable' }, 'its agent could not be stopped and may still be running (agent_unreachable)'],
    [{ step: 'graph_cleanup', code: 'ServiceUnavailable' }, 'its attack-chain nodes could not be removed from the graph (ServiceUnavailable)'],
    [{ step: 'log_cleanup', code: 'logs_unavailable', status: 503 }, 'its agent logs could not be deleted (logs_unavailable · HTTP 503)'],
  ] as const)('%o has its own sentence', (warning, sentence) => {
    expect(deleteWarningsText([warning])).toBe(`Session deleted, but ${sentence}.`)
  })

  test('several failed steps are listed in the order the route reported them', () => {
    expect(deleteWarningsText([
      { step: 'graph_cleanup', code: 'ServiceUnavailable' },
      { step: 'log_cleanup', code: 'orchestrator_timeout' },
    ])).toBe(
      'Session deleted, but its attack-chain nodes could not be removed from the graph (ServiceUnavailable); '
      + 'its agent logs could not be deleted (orchestrator_timeout).',
    )
  })
})
