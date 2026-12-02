/**
 * The graph page's lazy agent drawer (P1-6, R#7): nothing of the drawer is loaded until it is first
 * opened or a run of the viewer's is going; once mounted it stays mounted. The chunk is a double
 * here; LazyAgentDrawer.run.test.tsx renders the real drawer behind the gate.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/LazyAgentDrawer.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import { retryImport } from './lazyChunk'

const chunk = vi.hoisted(() => ({ renders: [] as Array<{ isOpen: boolean; ownRunActive?: unknown }> }))
vi.mock('./AgentDrawer', () => ({
  AgentDrawer: (props: { isOpen: boolean; ownRunActive?: unknown }) => {
    chunk.renders.push(props)
    return <div data-testid="agent-drawer">{props.isOpen ? 'open' : 'closed'}</div>
  },
}))

import { AgentDrawer } from './index'

afterEach(() => {
  cleanup()
  chunk.renders = []
})

const base = { onClose: () => {}, userId: 'u1', projectId: 'p1', sessionId: 's1' }

describe('the lazy agent drawer', () => {
  test('closed with no run of the viewer\'s: nothing of the drawer is mounted', async () => {
    render(<AgentDrawer {...base} isOpen={false} ownRunActive={false} />)
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.queryByTestId('agent-drawer')).toBeNull()
    expect(chunk.renders).toEqual([])
  })

  test('the first open mounts it, and a close keeps it mounted', async () => {
    const { rerender } = render(<AgentDrawer {...base} isOpen={false} ownRunActive={false} />)
    rerender(<AgentDrawer {...base} isOpen ownRunActive={false} />)
    expect(await screen.findByTestId('agent-drawer')).toHaveTextContent('open')
    rerender(<AgentDrawer {...base} isOpen={false} ownRunActive={false} />)
    expect(screen.getByTestId('agent-drawer')).toHaveTextContent('closed')
  })

  test('a run of the viewer\'s mounts it closed, and it stays mounted after the run ends', async () => {
    const { rerender } = render(<AgentDrawer {...base} isOpen={false} ownRunActive />)
    expect(await screen.findByTestId('agent-drawer')).toHaveTextContent('closed')
    rerender(<AgentDrawer {...base} isOpen={false} ownRunActive={false} />)
    expect(screen.getByTestId('agent-drawer')).toHaveTextContent('closed')
    // The gate's own flag is not a drawer prop.
    expect(chunk.renders.every((p) => !('ownRunActive' in p))).toBe(true)
  })

  test('the page module does not import the drawer: the barrel holds only the gate', async () => {
    const { readFileSync } = await import('node:fs')
    const { join } = await import('node:path')
    const barrel = readFileSync(join(__dirname, 'index.ts'), 'utf8')
    expect(barrel).not.toMatch(/from '\.\/(AIAssistantDrawer|AgentDrawer)'/)
    const gate = readFileSync(join(__dirname, 'LazyAgentDrawer.tsx'), 'utf8')
    expect(gate).not.toMatch(/^import .* from '\.\/(AIAssistantDrawer|AgentDrawer)'/m)
  })
})

describe('retryImport: a chunk that failed to load is asked again', () => {
  test('a load that fails then succeeds answers the module', async () => {
    const load = vi.fn()
      .mockRejectedValueOnce(Object.assign(new Error('Loading chunk 42 failed'), { name: 'ChunkLoadError' }))
      .mockResolvedValueOnce('module')
    await expect(retryImport(load, { delayMs: 1 })).resolves.toBe('module')
    expect(load).toHaveBeenCalledTimes(2)
  })

  test('a load that keeps failing throws its last error for the route\'s error boundary', async () => {
    const err = Object.assign(new Error('Loading chunk 42 failed'), { name: 'ChunkLoadError' })
    const load = vi.fn().mockRejectedValue(err)
    await expect(retryImport(load, { retries: 2, delayMs: 1 })).rejects.toBe(err)
    expect(load).toHaveBeenCalledTimes(3)
  })
})
