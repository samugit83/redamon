/**
 * The Navigator's bubbles are memoized (SHELL-14): a streamed frame parses only the answer being
 * written, and a re-render of the panel (a navigation) parses nothing again. The markdown renderer
 * is the real one, behind a spy that records each parse.
 *
 * Run: npx vitest run --no-file-parallelism src/components/navigator/MessageBubble.memo.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, cleanup, screen } from '@testing-library/react'

const md = vi.hoisted(() => ({ parsed: [] as string[] }))
vi.mock('react-markdown', async (orig) => {
  const real = await orig<typeof import('react-markdown')>()
  const Spy = (props: Parameters<typeof real.default>[0]) => {
    md.parsed.push(String(props.children))
    return <real.default {...props} />
  }
  return { ...real, default: Spy }
})

import { ChatView } from './views/ChatView'
import type { ChatMessage } from './useNavigatorChat'

afterEach(() => {
  cleanup()
  md.parsed = []
})

const msg = (over: Partial<ChatMessage>): ChatMessage => ({
  id: 'x', role: 'assistant', content: '', status: 'complete', routes: [], citations: [], trace: [], errorCode: null, ...over,
})

const onRetry = () => {}
const onOpenAgent = () => {}
const view = (messages: ChatMessage[]) => (
  <ChatView messages={messages} onRetry={onRetry} onOpenAgent={onOpenAgent} agentAllowed empty={<p>empty</p>} />
)

describe('memoized Navigator bubbles', () => {
  const q1 = msg({ id: 'q1', role: 'user', content: 'How do I schedule a scan?' })
  const a1 = msg({ id: 'a1', content: 'Open **Scan Timeline**.' })
  const q2 = msg({ id: 'q2', role: 'user', content: 'And on this project?' })
  const a2 = msg({ id: 'a2', content: 'Reading', status: 'streaming' })

  test('a streamed frame parses only the answer being written', () => {
    const { rerender } = render(view([q1, a1, q2, a2]))
    expect(md.parsed).toEqual(['Open **Scan Timeline**.', 'Reading'])
    md.parsed = []

    rerender(view([q1, a1, q2, { ...a2, content: 'Reading the project' }]))
    expect(md.parsed).toEqual(['Reading the project'])
    expect(screen.getByText('Reading the project')).toBeInTheDocument()
  })

  test('a re-render with the same messages parses nothing again', () => {
    const messages = [q1, a1, q2, { ...a2, status: 'complete' as const }]
    const { rerender } = render(view(messages))
    md.parsed = []
    rerender(view(messages))
    rerender(view([...messages]))
    expect(md.parsed).toEqual([])
  })
})
