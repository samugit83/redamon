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
    const views = [...lazySrc.matchAll(/^export const (\w+) = memo\(dynamic\(\n\s+\(\) => loadChunk\(\(\) => (load\w+)\(\)\.then\(/gm)]
    expect(views.length).toBe((lazySrc.match(/^export const /gm) ?? []).length)
    expect(views.length).toBeGreaterThanOrEqual(30)
    // Each loader is one dynamic import of a view module, the only import() of that module here.
    for (const [, , loader] of views) expect(lazySrc).toMatch(new RegExp(`^const ${loader} = \\(\\) => import\\('\\./components/[^']+'\\)$`, 'm'))
    for (const [, name] of views) expect(pageSrc, `${name} is not used by the page`).toMatch(new RegExp(`<${name}\\b`))
    // No Suspense boundary of the view's own (next/dynamic adds one for ssr: false or a loading
    // component): its fallback, once committed, would stay at least 300 ms (R2). The page's deferred
    // switch holds the old view while a chunk loads instead.
    expect(lazySrc).not.toMatch(/\{ ssr: |loading: [A-Z]/)
    expect(lazySrc.match(/\{ label: '[^']+' \}\),\n\)\)/g)?.length).toBe(views.length)
  })

  test('every view chunk is warmed once the graph has answered, and the tab bar does not wait for the body', () => {
    // The warm-up calls the very loaders the views load through: an import() written inside
    // dynamic() is a chunk of its own, and warming a twin of it leaves the click fetching.
    const viewLoaders = new Set([...lazySrc.matchAll(/dynamic\(\n\s+\(\) => loadChunk\(\(\) => (load\w+)\(\)/g)].map(m => m[1]))
    const list = lazySrc.slice(lazySrc.indexOf('const VIEW_CHUNKS'), lazySrc.indexOf(']\n', lazySrc.indexOf('const VIEW_CHUNKS')))
    const warmed = new Set([...list.matchAll(/^\s+(load\w+),$/gm)].map(m => m[1]))
    expect(viewLoaders.size).toBeGreaterThanOrEqual(29)
    expect([...viewLoaders].filter(l => !warmed.has(l)), 'views whose chunk is never warmed').toEqual([])
    expect([...warmed].filter(l => !viewLoaders.has(l)), 'warmed chunks no view loads').toEqual([])
    const imports = [...lazySrc.matchAll(/import\('([^']+)'\)/g)].map(m => m[1])
    expect(imports.length, 'a module imported from two places is two chunks').toBe(new Set(imports).size)
    expect(pageSrc).toContain('usePrefetchViewsWhenIdle(afterGraph.ready)')

    // The tabs show the pick at once; the body follows it in a deferred render, so a cached chunk
    // never commits the views' loading fallback.
    expect(pageSrc).toContain('const activeView = useDeferredValue(selectedView)')
    expect(pageSrc).toContain('const tableViewMode = useDeferredValue(selectedTableMode)')
    const tabs = pageSrc.slice(pageSrc.indexOf('<LiveViewTabs'), pageSrc.indexOf('/>', pageSrc.indexOf('<LiveViewTabs')))
    expect(tabs).toContain('activeView={selectedView}')
    expect(tabs).toContain('tableViewMode={selectedTableMode}')
    // The body renders the views from the deferred switch only: an urgent render of a view not yet
    // loaded would suspend into the route's loading.tsx.
    const body = pageSrc.slice(pageSrc.indexOf('<div ref={bodyRef}'), pageSrc.indexOf('<ReconLogs'))
    expect(body).toContain("activeView === 'table' ? (")
    expect(body).not.toMatch(/selected(View|TableMode)/)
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
