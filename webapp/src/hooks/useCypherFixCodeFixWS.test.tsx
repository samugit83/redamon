/**
 * What the CodeFix socket tells the person when it fails (G-4, G-7, G-36, G-37, G-50).
 *
 * A refused ticket used to leave a blank panel: the hook set `error`, but nothing
 * rendered it and no log entry was written. Agent errors carried only a fixed
 * sentence, so a bad token, a missing repository and a 429 all read the same.
 *
 * Run: npx vitest run src/hooks/useCypherFixCodeFixWS.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { renderHook, act, waitFor } from '@testing-library/react'

vi.mock('./agentWsUrl', () => ({ buildAgentWsUrl: () => 'ws://agent.test/ws/cypherfix-codefix' }))

import { useCypherFixCodeFixWS } from './useCypherFixCodeFixWS'

class FakeSocket {
  static instances: FakeSocket[] = []
  static OPEN = 1
  readyState = 1
  sent: Array<{ type: string }> = []
  onopen: (() => void) | null = null
  onmessage: ((e: MessageEvent) => void) | null = null
  onerror: ((e: Event) => void) | null = null
  onclose: ((e: CloseEvent) => void) | null = null

  constructor(public url: string) {
    FakeSocket.instances.push(this)
  }
  send(data: string) { this.sent.push(JSON.parse(data)) }
  close() {}
  receive(msg: unknown) { this.onmessage?.({ data: JSON.stringify(msg) } as MessageEvent) }
}

beforeEach(() => {
  FakeSocket.instances = []
  vi.stubGlobal('WebSocket', FakeSocket as unknown as typeof WebSocket)
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ ticket: 'tkt' }) }) as unknown as Response))
})
afterEach(() => { vi.unstubAllGlobals() })

async function connected() {
  const hook = renderHook(() => useCypherFixCodeFixWS({ userId: 'u1', projectId: 'p1' }))
  act(() => { hook.result.current.startFix('rem-1') })
  await waitFor(() => expect(FakeSocket.instances).toHaveLength(1))
  const sock = FakeSocket.instances[0]
  act(() => { sock.onopen?.() })
  act(() => { sock.receive({ type: 'connected', session_id: 's1' }) })
  return { ...hook, sock }
}

describe('useCypherFixCodeFixWS failures', () => {
  test('a refused ticket says why, with the status, and dials nothing', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(
      JSON.stringify({ error: 'Not found' }), { status: 404, headers: { 'Content-Type': 'application/json' } })))
    const { result, unmount } = renderHook(() => useCypherFixCodeFixWS({ userId: 'u1', projectId: 'p1' }))
    act(() => { result.current.startFix('rem-1') })
    await waitFor(() => expect(result.current.status).toBe('error'))
    expect(result.current.error).toBe('CodeFix authentication failed (could not obtain a ticket): Not found (HTTP 404)')
    expect(FakeSocket.instances).toHaveLength(0)
    unmount()
  })

  test('a clone failure names the step, the git exit code and the cause in the log', async () => {
    const { result, sock, unmount } = await connected()
    act(() => {
      sock.receive({ type: 'error', payload: {
        message: 'The repository could not be cloned.', code: 'clone_failed',
        step: 'clone', git_exit_code: 128, cause: 'repo_not_found',
      } })
    })
    const text = 'The repository could not be cloned. (clone_failed · step clone · git exit 128 · repo_not_found)'
    expect(result.current.error).toBe(text)
    expect(result.current.errorCode).toBe('clone_failed')
    // The activity log renders on the next animation frame.
    await waitFor(() => expect(result.current.activityLog.at(-1)).toMatchObject({ type: 'error', message: text }))
    unmount()
  })

  test('a model failure carries the provider class and status', async () => {
    const { result, sock, unmount } = await connected()
    act(() => {
      sock.receive({ type: 'error', payload: {
        message: 'The AI model call failed.', code: 'llm_error',
        error_class: 'RateLimitError', provider_status: 429,
      } })
    })
    expect(result.current.error).toBe('The AI model call failed. (llm_error · RateLimitError · provider HTTP 429)')
    unmount()
  })

  test('a pull request refusal carries GitHub status and title', async () => {
    const { result, sock, unmount } = await connected()
    act(() => {
      sock.receive({ type: 'error', payload: {
        message: 'The pull request could not be created.', code: 'pr_failed',
        step: 'create_pr', github_status: 403, github_message: 'Resource not accessible by integration',
      } })
    })
    expect(result.current.error).toBe('The pull request could not be created. (pr_failed · step create_pr · ' +
      'GitHub HTTP 403 · GitHub: Resource not accessible by integration)')
    unmount()
  })

  test('a close the page did not ask for shows its code and reason', async () => {
    const { result, sock, unmount } = await connected()
    act(() => { sock.onclose?.({ code: 1008, reason: 'ticket auth not configured' } as CloseEvent) })
    expect(result.current.status).toBe('error')
    expect(result.current.error).toBe('The connection to the CodeFix agent closed (code 1008: ticket auth not configured)')
    unmount()
  })

  test('our own close is not an error', async () => {
    const { result, sock, unmount } = await connected()
    act(() => { sock.onclose?.({ code: 1005, reason: '' } as CloseEvent) })
    expect(result.current.error).toBeNull()
    unmount()
  })
})

/**
 * A run outlives the tab that started it (CypherFix bug 7): a tab opened over it
 * attaches and is replayed what the run sent, the review that waits included.
 */
describe('useCypherFixCodeFixWS attaching to a run already going', () => {
  async function attached() {
    const hook = renderHook(() => useCypherFixCodeFixWS({ userId: 'u1', projectId: 'p1' }))
    act(() => { hook.result.current.attachFix('rem-1') })
    await waitFor(() => expect(FakeSocket.instances).toHaveLength(1))
    const sock = FakeSocket.instances[0]
    act(() => { sock.onopen?.() })
    act(() => { sock.receive({ type: 'connected', session_id: 's2' }) })
    return { ...hook, sock }
  }

  test('it asks to attach, never to start a second run', async () => {
    const { sock, unmount } = await attached()
    expect(sock.sent.map(m => m.type)).toEqual(['init', 'attach'])
    expect(sock.sent[1]).toEqual({ type: 'attach', payload: { remediation_id: 'rem-1' } })
    unmount()
  })

  test('the replay brings back the blocks and the review waiting for this person', async () => {
    const { result, sock, unmount } = await attached()
    const block = {
      block_id: 'b1', file_path: 'app.py', language: 'python', old_code: 'a', new_code: 'b',
      context_before: '', context_after: '', start_line: 1, end_line: 1, description: 'd', status: 'pending',
    }
    act(() => {
      sock.receive({ type: 'attached', payload: { remediation_id: 'rem-1', running: true, trimmed: 0 } })
    })
    expect(result.current.status).toBe('running')
    act(() => {
      sock.receive({ type: 'codefix_phase', payload: { phase: 'implementing_fix', description: '' } })
      sock.receive({ type: 'diff_block', payload: block })
      sock.receive({ type: 'codefix_phase', payload: { phase: 'awaiting_approval', description: '' } })
    })
    expect(result.current.status).toBe('awaiting_approval')
    expect(result.current.diffBlocks).toEqual([block])
    await waitFor(() => expect(result.current.activityLog.map(e => e.type)).toEqual(['phase', 'diff_block', 'phase']))
    act(() => { result.current.sendBlockDecision('b1', 'accept') })
    expect(sock.sent.at(-1)).toEqual({ type: 'block_decision', payload: { block_id: 'b1', decision: 'accept' } })
    unmount()
  })

  test('no run to follow leaves the tab ready to start one, with no error', async () => {
    const { result, sock, unmount } = await attached()
    act(() => { sock.receive({ type: 'not_running', payload: { remediation_id: 'rem-1' } }) })
    expect(result.current.status).toBe('connected')
    expect(result.current.error).toBeNull()
    expect(result.current.activityLog).toEqual([])
    unmount()
  })
})

/**
 * CFX-2: the activity log goes through a stream buffer. A burst (the replay of an attach, a run of
 * events) is one render, a reasoning chunk extends the newest entry in place, and a tool's
 * completion lands on its own running entry.
 */
describe('useCypherFixCodeFixWS activity log buffering', () => {
  test('a burst of events is one render, after the frame', async () => {
    let renders = 0
    const hook = renderHook(() => { renders++; return useCypherFixCodeFixWS({ userId: 'u1', projectId: 'p1' }) })
    act(() => { hook.result.current.startFix('rem-1') })
    await waitFor(() => expect(FakeSocket.instances).toHaveLength(1))
    const sock = FakeSocket.instances[0]
    act(() => { sock.onopen?.() })
    act(() => { sock.receive({ type: 'connected', session_id: 's1' }) })
    await waitFor(() => expect(hook.result.current.status).toBe('connected'))
    const before = renders
    act(() => { for (let i = 0; i < 200; i++) sock.receive({ type: 'thinking', payload: { thought: `t${i}` } }) })
    expect(renders).toBe(before)
    await waitFor(() => expect(hook.result.current.activityLog).toHaveLength(200))
    expect(renders).toBe(before + 1)
    expect(hook.result.current.thinking).toBe('t199')
    hook.unmount()
  })

  test('a chunk extends the newest reasoning entry; after another entry it starts a new one', async () => {
    const { result, sock, unmount } = await connected()
    act(() => {
      sock.receive({ type: 'thinking', payload: { thought: 'Look' } })
      sock.receive({ type: 'thinking_chunk', payload: { chunk: 'ing at the' } })
      sock.receive({ type: 'thinking_chunk', payload: { chunk: ' handler' } })
      sock.receive({ type: 'tool_start', payload: { tool_name: 'github_read', tool_args: { file_path: 'a.py' } } })
      sock.receive({ type: 'thinking_chunk', payload: { chunk: 'Next' } })
    })
    await waitFor(() => expect(result.current.activityLog).toHaveLength(3))
    expect(result.current.activityLog.map(e => e.type === 'thinking' ? e.text : e.type)).toEqual(['Looking at the handler', 'tool', 'Next'])
    expect(result.current.thinking).toBe('Next')
    unmount()
  })

  test('a tool completion lands on the newest running entry of that tool, and only there', async () => {
    const { result, sock, unmount } = await connected()
    act(() => {
      sock.receive({ type: 'tool_start', payload: { tool_name: 'github_grep', tool_args: {} } })
      sock.receive({ type: 'tool_complete', payload: { tool_name: 'github_grep', success: true, output_summary: 'first' } })
      sock.receive({ type: 'tool_start', payload: { tool_name: 'github_grep', tool_args: {} } })
      sock.receive({ type: 'tool_complete', payload: { tool_name: 'github_grep', success: false, output_summary: 'second' } })
    })
    await waitFor(() => expect(result.current.activityLog).toHaveLength(2))
    expect(result.current.activityLog).toMatchObject([
      { type: 'tool', status: 'done', output: 'first' },
      { type: 'tool', status: 'error', output: 'second' },
    ])
    unmount()
  })

  test('a new start releases the previous run\'s entries', async () => {
    const { result, sock, unmount } = await connected()
    act(() => { sock.receive({ type: 'thinking', payload: { thought: 'old run' } }) })
    await waitFor(() => expect(result.current.activityLog).toHaveLength(1))
    act(() => { result.current.startFix('rem-2') })
    await waitFor(() => expect(result.current.activityLog).toEqual([]))
    expect(result.current.thinking).toBe('')
    unmount()
  })
})
