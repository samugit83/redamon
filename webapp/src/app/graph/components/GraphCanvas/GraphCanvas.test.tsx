import { useEffect } from 'react'
import { render } from '@testing-library/react'
import { beforeEach, expect, it, vi } from 'vitest'
import { GraphCanvas } from './GraphCanvas'
import type { GraphData } from '../../types'

// The canvas stand-in records its props and how often it mounted.
const h = vi.hoisted(() => ({ props: {} as Record<string, unknown>, mounts: 0, unmounts: 0 }))
function FakeCanvas(props: Record<string, unknown>) {
  useEffect(() => { h.props = props }, [props])
  useEffect(() => {
    h.mounts++
    return () => { h.unmounts++ }
  }, [])
  return null
}
vi.mock('./GraphCanvas3D', () => ({ GraphCanvas3D: FakeCanvas }))
vi.mock('./GraphCanvas2D', () => ({ GraphCanvas2D: FakeCanvas }))

const graph = (ids: string[]): GraphData => ({
  projectId: 'synthetic',
  nodes: ids.map(id => ({ id, name: `synthetic-${id}`, type: 'Domain', properties: {} })),
  links: [],
})

const canvas = (props: Partial<Parameters<typeof GraphCanvas>[0]> = {}) => (
  <GraphCanvas data={graph(['a', 'b'])} isLoading={false} error={null} projectId="synthetic" is3D
    width={800} height={600} showLabels selectedNode={null} onNodeClick={vi.fn()} {...props} />
)

beforeEach(() => { h.mounts = 0; h.unmounts = 0; h.props = {} })

it('keeps the shown size while inactive, when a hidden container measures 0x0', () => {
  const view = render(canvas())
  expect(h.props).toMatchObject({ width: 800, height: 600, active: true })
  view.rerender(canvas({ width: 0, height: 0, active: false }))
  expect(h.props).toMatchObject({ width: 800, height: 600, active: false })
  view.rerender(canvas({ width: 1024, height: 700, active: true }))
  expect(h.props).toMatchObject({ width: 1024, height: 700, active: true })
  expect(h.mounts).toBe(1)
  expect(h.unmounts).toBe(0)
  view.unmount()
})
