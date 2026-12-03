/**
 * A Fireteam member's confirmation on a timeline at its cap: the pending wave is found by id in the
 * timeline as it is now, not by its index in the last rendered window, which every push past the cap
 * shifts. The answer goes out, and the lock clears, so the next confirmation is not ignored.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/hooks/useSendHandlers.fireteamConfirm.test.ts
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { DEFAULT_STREAM_CAP } from '@/lib/streamBuffer'
import type { ChatItem, FireteamItem, FireteamMemberPanel, Message } from '../types'
import type { PlanWaveItem } from '../AgentTimeline'
import { ringTimeline } from './__testing__/chatTimeline'
import { emptyAnswerUndo } from './answerUndo'
import { useSendHandlers } from './useSendHandlers'

const message = (i: number): Message => ({ type: 'message', id: `m-${i}`, role: 'assistant', content: `message ${i}`, timestamp: new Date(0) })

const pendingWave = (id: string): PlanWaveItem => ({
  type: 'plan_wave', id, timestamp: new Date(0), wave_id: `wave-${id}`, plan_rationale: 'probe', tool_count: 1,
  status: 'pending_approval', tools: [],
})

const member = (memberId: string, waves: PlanWaveItem[]): FireteamMemberPanel => ({
  member_id: memberId, name: memberId, task: 'probe', skills: [], status: 'running', started_at: new Date(0),
  iterations_used: 0, tokens_used: 0, input_tokens_used: 0, output_tokens_used: 0, findings_count: 0,
  tools: [], planWaves: waves,
})

const fireteam = (members: FireteamMemberPanel[]): FireteamItem => ({
  type: 'fireteam', id: 'ft-1', fireteam_id: 'ft-1', iteration: 1, plan_rationale: 'split', timestamp: new Date(0),
  started_at: new Date(0), status: 'running', members,
})

function setup(rendered: readonly ChatItem[], setChatItems: (u: ChatItem[] | ((p: ChatItem[]) => ChatItem[])) => void) {
  const sendFireteamMemberConfirmation = vi.fn()
  const isProcessingToolConfirmation = { current: false }
  const base: Record<string, unknown> = {
    inputValue: '', isLoading: true, chatItems: rendered, activeSkill: null,
    awaitingApproval: false, awaitingQuestion: false, awaitingToolConfirmation: false,
    toolConfirmationRequest: null, questionRequest: null, modificationText: '', answerText: '', selectedOptions: [],
    conversationId: 'c1', projectId: 'p1', userId: 'alice', sessionId: 's1',
    setChatItems, sendFireteamMemberConfirmation, isProcessingToolConfirmation,
    answerUndo: { current: emptyAnswerUndo() },
  }
  for (const ref of ['awaitingToolConfirmationRef', 'pendingApprovalToolId', 'pendingApprovalWaveId']) base[ref] = { current: null }
  const deps = new Proxy(base, {
    get: (target, key: string) => {
      if (!(key in target)) target[key] = vi.fn()
      return target[key]
    },
  }) as unknown as Parameters<typeof useSendHandlers>[0]
  const { result } = renderHook(() => useSendHandlers(deps))
  return { result, sendFireteamMemberConfirmation, isProcessingToolConfirmation }
}

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers() })

describe('a Fireteam confirmation on a timeline at its cap', () => {
  test('pushes since the last render shift the window: the right wave is answered, and the next answer goes out too', () => {
    const team = fireteam([member('alpha', [pendingWave('w1'), pendingWave('w2')]), member('bravo', [pendingWave('w3')])])
    const fill = Array.from({ length: DEFAULT_STREAM_CAP - 1 }, (_, i) => message(i))
    const { setChatItems, timeline, items } = ringTimeline([...fill.slice(0, 10), team, ...fill.slice(10)])
    // What the drawer last rendered; three events arrive before the click, each evicting the oldest item.
    const rendered = items()
    for (let i = 0; i < 3; i++) timeline.append(message(10_000 + i))
    expect(items().length).toBe(DEFAULT_STREAM_CAP)
    expect(items()[10]).not.toBe(team)

    const { result, sendFireteamMemberConfirmation, isProcessingToolConfirmation } = setup(rendered, setChatItems)
    act(() => { result.current.handleTimelineToolConfirmation('w2', 'reject') })

    expect(sendFireteamMemberConfirmation).toHaveBeenCalledWith('ft-1', 'alpha', 'reject')
    const after = items().find((it): it is FireteamItem => it.type === 'fireteam')!
    expect(after.members[0].planWaves.map(w => [w.id, w.status, w.interpretation])).toEqual([
      ['w1', 'pending_approval', undefined],
      ['w2', 'error', 'Rejected by user'],
    ])
    expect(after.members[1].planWaves.map(w => w.id)).toEqual(['w3'])
    // No other item was touched: the one now at the fireteam's rendered index is still a message.
    expect(items()[10]).toMatchObject({ type: 'message', content: 'message 12' })

    act(() => { vi.advanceTimersByTime(500) })
    expect(isProcessingToolConfirmation.current).toBe(false)
    act(() => { result.current.handleTimelineToolConfirmation('w3', 'approve') })
    expect(sendFireteamMemberConfirmation).toHaveBeenLastCalledWith('ft-1', 'bravo', 'approve')
    const last = items().find((it): it is FireteamItem => it.type === 'fireteam')!
    expect(last.members[1].planWaves).toEqual([])
  })

  test('a card update that throws still sends the answer and releases the lock', () => {
    const team = fireteam([member('alpha', [pendingWave('w1')])])
    const { result, sendFireteamMemberConfirmation, isProcessingToolConfirmation } = setup([team], () => {
      throw new TypeError('boom')
    })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    act(() => { result.current.handleTimelineToolConfirmation('w1', 'approve') })
    expect(sendFireteamMemberConfirmation).toHaveBeenCalledWith('ft-1', 'alpha', 'approve')
    act(() => { vi.advanceTimersByTime(500) })
    expect(isProcessingToolConfirmation.current).toBe(false)
  })

  test('a wave that left the timeline meanwhile changes nothing on screen, and the answer still goes out', () => {
    const team = fireteam([member('alpha', [pendingWave('w1')])])
    const { setChatItems, items } = ringTimeline([message(0)])
    const { result, sendFireteamMemberConfirmation } = setup([team], setChatItems)
    const before = items()
    act(() => { result.current.handleTimelineToolConfirmation('w1', 'approve') })
    expect(items()).toEqual(before)
    expect(sendFireteamMemberConfirmation).toHaveBeenCalledWith('ft-1', 'alpha', 'approve')
  })
})
