/**
 * The graph page's bottom bar (node-type chips, session chains) filters the graph and the All Nodes
 * table, so it shows only under those two; every other view (Reverse Shell, the terminal, RoE, the
 * Logs tab, any other table) hides it.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/PageBottomBar/PageBottomBar.test.tsx
 */
import { describe, test, expect, beforeAll, afterEach, vi } from 'vitest'
import { render, cleanup } from '@testing-library/react'
import type { TableViewMode, ViewMode } from '../ViewTabs'
import { PageBottomBar } from './PageBottomBar'

// jsdom lays nothing out and has no ResizeObserver; the bar only watches its own width with it.
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
})
afterEach(cleanup)

function bar(activeView: ViewMode, tableViewMode?: TableViewMode) {
  const { container } = render(
    <PageBottomBar data={{ nodes: [], links: [], projectId: 'p1' }} is3D={false} showLabels={false}
      activeView={activeView} tableViewMode={tableViewMode} nodeTypeCounts={{ Domain: 1 }} />,
  )
  return container.firstChild
}

describe('PageBottomBar visibility', () => {
  test('shown under the graph and the All Nodes table', () => {
    expect(bar('graph')).not.toBeNull()
    cleanup()
    expect(bar('table', 'all')).not.toBeNull()
  })

  test('hidden under the Logs tab, Reverse Shell, the terminal, RoE and any other table', () => {
    const hidden: [ViewMode, TableViewMode?][] = [['logs'], ['sessions'], ['terminal'], ['roe'], ['table', 'triage']]
    for (const [view, mode] of hidden) {
      expect(bar(view, mode), `${view}${mode ? `/${mode}` : ''}`).toBeNull()
      cleanup()
    }
  })
})
