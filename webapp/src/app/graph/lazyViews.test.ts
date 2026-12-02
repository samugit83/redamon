/**
 * P5-1: /graph's first load carries the map's page and none of its other views. Every view is a
 * `next/dynamic` chunk loaded through loadChunk (a failed load shows Retry in place, never the
 * route's error page), and the page imports none of them, nor the canvas, statically.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/lazyViews.test.ts
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const read = (path: string) => readFileSync(join(process.cwd(), 'src/app/graph', path), 'utf8')
const pageSrc = read('page.tsx')
const lazySrc = read('lazyViews.tsx')
const hostSrc = read('components/GraphCanvasHost/GraphCanvasHost.tsx')
const tabsSrc = read('components/ViewTabs/ViewTabs.tsx')

const staticImports = (src: string) => [...src.matchAll(/^import (?!type )[^;]*?from '([^']+)'/gm)].map(m => m[1])

describe('the graph page loads its views on demand', () => {
  test('every view is a dynamic chunk behind loadChunk', () => {
    const views = [...lazySrc.matchAll(/^export const (\w+) = memo\(dynamic\(\n\s+\(\) => loadChunk\(\(\) => import\('([^']+)'\)/gm)]
    expect(views.length).toBe((lazySrc.match(/^export const /gm) ?? []).length)
    expect(views.length).toBeGreaterThanOrEqual(30)
    for (const [, name] of views) expect(pageSrc, `${name} is not used by the page`).toMatch(new RegExp(`<${name}\\b`))
    expect(lazySrc).toContain('{ ssr: false, loading: ViewLoading }')
  })

  test('the page imports no view, table or canvas module statically', () => {
    const imported = staticImports(pageSrc)
    for (const heavy of [
      './components/GraphCanvas', './components/GraphCanvas/GraphCanvas', './components/RedZoneTables',
      './components/DataTable', './components/NodeDetailsTable', './components/JsReconTable',
      './components/GraphViews', './components/ReconDelta', './components/Triage/TriageTable',
      './components/MutedNodes/MutedNodesTable', './components/NodeFilters/NodeFiltersView',
      './components/ScanSchedule', './components/KaliTerminal', './components/RoeViewer', './components/LogsView',
    ]) {
      expect(imported, heavy).not.toContain(heavy)
    }
  })

  test('the canvas is a dynamic chunk too, and the 2D threshold is read without it', () => {
    expect(hostSrc).toMatch(/dynamic\(\n\s+\(\) => loadChunk<GraphCanvasProps>\(\n\s+\(\) => import\('\.\.\/GraphCanvas\/GraphCanvas'\)/)
    expect(staticImports(hostSrc)).not.toContain('../GraphCanvas/GraphCanvas')
    expect(pageSrc).toContain("import { AUTO_2D_THRESHOLD } from './config/graph'")
    expect(staticImports(tabsSrc)).not.toContain('../GraphCanvas')
  })

  test('the map view prefetches the canvas chunk alongside the graph read, and no other view does', () => {
    const at = pageSrc.indexOf("const prefetchCanvas = activeView === 'graph' && graphFetchEnabled")
    expect(at).toBeGreaterThan(-1)
    const effect = pageSrc.slice(at, pageSrc.indexOf('}, [prefetchCanvas, is3D])', at))
    expect(effect).toContain('if (!prefetchCanvas) return')
    expect(effect).toContain("void import('./components/GraphCanvas/GraphCanvas')")
    expect(pageSrc.match(/import\('\.\/components\/GraphCanvas\/GraphCanvas'\)/g)).toHaveLength(1)
  })
})
