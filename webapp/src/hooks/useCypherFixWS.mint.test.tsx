/**
 * Leaving during the ticket mint (CFX-3). Both CypherFix sockets mint a ws-ticket before dialing;
 * a page left, or a project switched, while that request was in flight used to dial anyway when
 * it answered: an orphan socket sending INIT and a 30 s ping for a page no one is on, or a socket
 * for the previous project writing its run into the new view.
 *
 * W1 review, finding 7: the CodeFix start or attach waiting on an abandoned mint is dropped with it,
 * and the status leaves "connecting": the next project's socket sends only that project's command.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useCypherFixWS.mint.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { StrictMode, type ReactNode } from 'react'

vi.mock('./agentWsUrl', () => ({ buildAgentWsUrl: (path: string) => `ws://agent.test${path}` }))

import { useCypherFixTriageWS } from './useCypherFixTriageWS'
import { useCypherFixCodeFixWS } from './useCypherFixCodeFixWS'
import { CypherFixCodeFixMessageType } from '@/lib/cypherfix-types'

class FakeSocket {
  static instances: FakeSocket[] = []
  static OPEN = 1
  readyState = 1
  sent: Array<{ type: string; payload: Record<string, unknown> }> = []
  onopen: (() => void) | null = null
  onmessage: ((e: MessageEvent) => void) | null = null
  onerror: ((e: Event) => void) | null = null
  onclose: ((e: CloseEvent) => void) | null = null
  constructor(public url: string) { FakeSocket.instances.push(this) }
  send(data: string) { this.sent.push(JSON.parse(data)) }
  close() {}
}

/** Each ticket request waits until the test answers it, by the project it names. */
let mints: Array<{ projectId: string; answer: () => void }>

async function answerMints(projectId?: string) {
  const due = mints.filter(m => projectId === undefined || m.projectId === projectId)
  mints = mints.filter(m => !due.includes(m))
  await act(async () => {
    due.forEach(m => m.answer())
    await new Promise(r => setTimeout(r, 0))
  })
}

beforeEach(() => {
  FakeSocket.instances = []
  mints = []
  vi.stubGlobal('WebSocket', FakeSocket as unknown as typeof WebSocket)
  vi.stubGlobal('fetch', vi.fn((_url: string, init?: RequestInit) => new Promise<Response>(resolve => {
    const { projectId } = JSON.parse(String(init?.body)) as { projectId: string }
    mints.push({ projectId, answer: () => resolve(new Response(JSON.stringify({ ticket: `tkt-${projectId}` }))) })
  })))
})
afterEach(() => { vi.unstubAllGlobals() })

describe('triage socket', () => {
  test('the page left while the ticket is minted: no socket is opened', async () => {
    const { unmount } = renderHook(() => useCypherFixTriageWS({ userId: 'u1', projectId: 'p1', autoConnect: true }))
    expect(mints).toHaveLength(1)
    unmount()
    await answerMints()
    expect(FakeSocket.instances).toHaveLength(0)
  })

  test('a project switch during the mint opens one socket, for the project now shown', async () => {
    const { rerender, unmount } = renderHook(({ projectId }) => useCypherFixTriageWS({ userId: 'u1', projectId, autoConnect: true }),
      { initialProps: { projectId: 'p1' } })
    rerender({ projectId: 'p2' })
    expect(mints.map(m => m.projectId)).toEqual(['p1', 'p2'])
    await answerMints('p2')
    await answerMints('p1')
    expect(FakeSocket.instances).toHaveLength(1)
    const sock = FakeSocket.instances[0]
    act(() => { sock.onopen?.() })
    expect(sock.sent[0]).toMatchObject({ type: 'init', payload: { project_id: 'p2' } })
    unmount()
  })

  test('a Strict Mode remount still connects, once', async () => {
    const wrapper = ({ children }: { children: ReactNode }) => <StrictMode>{children}</StrictMode>
    const { result, unmount } = renderHook(() => useCypherFixTriageWS({ userId: 'u1', projectId: 'p1', autoConnect: true }), { wrapper })
    await answerMints()
    expect(FakeSocket.instances).toHaveLength(1)
    expect(result.current.status).toBe('connecting')
    unmount()
  })
})

describe('CodeFix socket', () => {
  test('the page left while the ticket is minted: no socket is opened', async () => {
    const { result, unmount } = renderHook(() => useCypherFixCodeFixWS({ userId: 'u1', projectId: 'p1' }))
    act(() => { result.current.startFix('rem-1') })
    expect(mints).toHaveLength(1)
    unmount()
    await answerMints()
    expect(FakeSocket.instances).toHaveLength(0)
  })

  test('a project switch during the mint opens no socket for the previous project', async () => {
    const { result, rerender, unmount } = renderHook(({ projectId }) => useCypherFixCodeFixWS({ userId: 'u1', projectId }),
      { initialProps: { projectId: 'p1' } })
    act(() => { result.current.startFix('rem-1') })
    rerender({ projectId: 'p2' })
    await answerMints('p1')
    expect(FakeSocket.instances).toHaveLength(0)

    act(() => { result.current.startFix('rem-2') })
    await answerMints('p2')
    expect(FakeSocket.instances).toHaveLength(1)
    const sock = FakeSocket.instances[0]
    act(() => { sock.onopen?.() })
    expect(sock.sent[0]).toMatchObject({ type: 'init', payload: { project_id: 'p2' } })
    unmount()
  })

  test('a start left behind by a project switch is dropped: the next project\'s attach sends only its own item', async () => {
    const { result, rerender, unmount } = renderHook(({ projectId }) => useCypherFixCodeFixWS({ userId: 'u1', projectId }),
      { initialProps: { projectId: 'p1' } })
    act(() => { result.current.startFix('rem-p1') })
    expect(result.current.status).toBe('connecting')
    rerender({ projectId: 'p2' })
    await answerMints('p1')
    expect(result.current.status).toBe('disconnected')

    act(() => { result.current.attachFix('rem-p2') })
    await answerMints('p2')
    const sock = FakeSocket.instances[0]
    act(() => {
      sock.onopen?.()
      sock.onmessage?.({ data: JSON.stringify({ type: CypherFixCodeFixMessageType.CONNECTED, payload: {} }) } as MessageEvent)
    })
    expect(result.current.status).toBe('connected')
    const commands = sock.sent.filter(m => m.type !== 'init')
    expect(commands).toEqual([{ type: CypherFixCodeFixMessageType.ATTACH, payload: { remediation_id: 'rem-p2' } }])
    unmount()
  })
})
