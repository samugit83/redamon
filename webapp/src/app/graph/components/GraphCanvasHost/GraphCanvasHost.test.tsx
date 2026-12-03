/**
 * P5-1 / GRAPH-15: the canvas (three.js and the force-graph renderers) is a chunk the page asks for
 * only when the map is first shown; once mounted it stays mounted, hidden and paused, while
 * another view is shown (GRAPH-8). Switched off or over the node cap, it is unmounted.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/GraphCanvasHost/GraphCanvasHost.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, act } from '@testing-library/react'
import { useEffect } from 'react'
import type { ComponentProps } from 'react'

const canvas = vi.hoisted(() => ({ requested: 0, mounts: 0, unmounts: 0, active: [] as boolean[] }))
vi.mock('../GraphCanvas/GraphCanvas', () => {
  canvas.requested++
  return {
    GraphCanvas: ({ active }: { active?: boolean }) => {
      canvas.active.push(active ?? true)
      useEffect(() => {
        canvas.mounts++
        return () => { canvas.unmounts++ }
      }, [])
      return <div data-testid="canvas" />
    },
  }
})

import { GraphCanvasHost } from './GraphCanvasHost'

afterEach(cleanup)

type HostProps = ComponentProps<typeof GraphCanvasHost>
const base: Omit<HostProps, 'show' | 'mountable'> = {
  data: undefined, isLoading: false, error: null, projectId: 'p1', is3D: false, width: 800, height: 600,
  showLabels: true, selectedNode: null, onNodeClick: () => {},
}

const settle = () => act(async () => { await new Promise(r => setTimeout(r, 0)) })

describe('the lazy, kept canvas', () => {
  test('its chunk is not asked for until the map shows; then it stays mounted across tab switches', async () => {
    const { rerender } = render(<GraphCanvasHost {...base} show={false} mountable />)
    await settle()
    expect(canvas.requested).toBe(0)
    expect(screen.queryByTestId('graph-canvas-host')).toBeNull()

    rerender(<GraphCanvasHost {...base} show mountable />)
    expect(await screen.findByTestId('canvas')).toBeInTheDocument()
    expect(canvas.requested).toBe(1)
    expect(canvas.mounts).toBe(1)
    expect(canvas.active.at(-1)).toBe(true)

    // Another tab: hidden and paused, not unmounted.
    rerender(<GraphCanvasHost {...base} show={false} mountable />)
    expect(screen.getByTestId('canvas')).toBeInTheDocument()
    expect(screen.getByTestId('graph-canvas-host').className).toContain('hidden')
    expect(canvas.active.at(-1)).toBe(false)
    expect(canvas.unmounts).toBe(0)

    rerender(<GraphCanvasHost {...base} show mountable />)
    expect(screen.getByTestId('graph-canvas-host').className).toContain('shown')
    expect(canvas.active.at(-1)).toBe(true)
    expect(canvas.mounts).toBe(1)
    expect(canvas.requested).toBe(1)

    // Rendering switched off: the canvas goes, and comes back when switched on.
    rerender(<GraphCanvasHost {...base} show={false} mountable={false} />)
    expect(screen.queryByTestId('canvas')).toBeNull()
    expect(canvas.unmounts).toBe(1)
    rerender(<GraphCanvasHost {...base} show mountable />)
    expect(await screen.findByTestId('canvas')).toBeInTheDocument()
    expect(canvas.mounts).toBe(2)
  })
})
