/**
 * The lazy drawer made its first open wait for its chunk (a Wave 1 regression). Its code is now
 * fetched ahead: once the page is idle after the graph answered, or as soon as the pointer or the
 * keyboard reaches the AI Agent button, before any click. The code only: nothing mounts, so nothing
 * is read and no socket opens. The chunk is a double whose module body counts its loads.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/LazyAgentDrawer.prefetch.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, renderHook, screen, cleanup, fireEvent, act } from '@testing-library/react'

const chunk = { loads: 0, renders: 0 }

type Gate = typeof import('./LazyAgentDrawer')

let idle: Array<() => void>
beforeEach(() => {
  // A fresh module registry per test, so each test's page loads the chunk anew.
  vi.resetModules()
  vi.doMock('./AgentDrawer', () => {
    chunk.loads++
    return {
      AgentDrawer: () => {
        chunk.renders++
        return <div data-testid="agent-drawer" />
      },
    }
  })
  chunk.loads = 0
  chunk.renders = 0
  idle = []
  vi.stubGlobal('requestIdleCallback', vi.fn((cb: () => void) => idle.push(cb)))
  vi.stubGlobal('cancelIdleCallback', vi.fn())
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 200 })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.doUnmock('./AgentDrawer')
})

const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 0)) })
const base = { onClose: () => {}, userId: 'u1', projectId: 'p1', sessionId: 's1' }

describe("the drawer's chunk is fetched before the first click", () => {
  test('nothing before the graph has answered; once it has, on the next idle moment, without mounting the drawer', async () => {
    const { LazyAgentDrawer: AgentDrawer, usePrefetchAgentDrawerWhenIdle }: Gate = await import('./LazyAgentDrawer')
    render(<AgentDrawer {...base} isOpen={false} ownRunActive={false} />)
    const hook = renderHook(({ ready }) => usePrefetchAgentDrawerWhenIdle(ready), { initialProps: { ready: false } })
    await settle()
    expect(idle).toEqual([])
    expect(chunk.loads).toBe(0)

    hook.rerender({ ready: true })
    expect(chunk.loads).toBe(0)
    await act(async () => { idle.forEach((run) => run()) })
    await settle()
    expect(chunk.loads).toBe(1)
    expect(chunk.renders).toBe(0)
    expect(screen.queryByTestId('agent-drawer')).toBeNull()
    expect(fetch).not.toHaveBeenCalled()
  })

  test('without requestIdleCallback (Safari) it still comes, a moment after the graph answered', async () => {
    vi.stubGlobal('requestIdleCallback', undefined)
    vi.useFakeTimers()
    try {
      const { usePrefetchAgentDrawerWhenIdle }: Gate = await import('./LazyAgentDrawer')
      renderHook(() => usePrefetchAgentDrawerWhenIdle(true))
      expect(chunk.loads).toBe(0)
      await act(async () => { await vi.advanceTimersByTimeAsync(2_000) })
      expect(chunk.loads).toBe(1)
    } finally {
      vi.useRealTimers()
    }
  })

  test('the pointer on the AI Agent button fetches it; the keyboard reaching it does too; no click needed', async () => {
    const { prefetchAgentDrawer }: Gate = await import('./LazyAgentDrawer')
    const { GraphToolbar } = await import('../GraphToolbar/GraphToolbar')
    const onToggleAI = vi.fn()
    render(
      <GraphToolbar
        projectId="p1" is3D={false} showLabels onToggle3D={() => {}} onToggleLabels={() => {}}
        onToggleAI={onToggleAI} onAIIntent={prefetchAgentDrawer}
      />,
    )
    const button = screen.getByLabelText('Toggle AI Agent')
    fireEvent.pointerEnter(button)
    await settle()
    expect(chunk.loads).toBe(1)
    fireEvent.focus(button)
    await settle()
    expect(chunk.loads).toBe(1)
    expect(onToggleAI).not.toHaveBeenCalled()
    expect(chunk.renders).toBe(0)
  })

  test('the keyboard alone (focus) fetches it as well', async () => {
    const { prefetchAgentDrawer }: Gate = await import('./LazyAgentDrawer')
    const { GraphToolbar } = await import('../GraphToolbar/GraphToolbar')
    render(
      <GraphToolbar projectId="p1" is3D={false} showLabels onToggle3D={() => {}} onToggleLabels={() => {}} onAIIntent={prefetchAgentDrawer} />,
    )
    fireEvent.focus(screen.getByLabelText('Toggle AI Agent'))
    await settle()
    expect(chunk.loads).toBe(1)
  })

  test('the first open after a prefetch mounts the drawer from the fetched chunk', async () => {
    const { LazyAgentDrawer: AgentDrawer, prefetchAgentDrawer }: Gate = await import('./LazyAgentDrawer')
    prefetchAgentDrawer()
    await settle()
    expect(chunk.loads).toBe(1)
    render(<AgentDrawer {...base} isOpen ownRunActive={false} />)
    expect(await screen.findByTestId('agent-drawer')).toBeInTheDocument()
    expect(chunk.loads).toBe(1)
  })
})

describe('the graph page wires both (source guard: the page needs a whole stack of providers)', () => {
  test('idle after the graph read, and the AI Agent button\'s pointer and focus', async () => {
    const { readFileSync } = await import('node:fs')
    const { join } = await import('node:path')
    const page = readFileSync(join(__dirname, '..', '..', 'page.tsx'), 'utf8')
    expect(page).toContain('usePrefetchAgentDrawerWhenIdle(afterGraph.ready)')
    expect(page).toContain('onAIIntent={prefetchAgentDrawer}')
  })
})
